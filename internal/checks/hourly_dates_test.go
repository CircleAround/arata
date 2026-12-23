package checks

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/CircleAround/arata/internal/collect"
)

// hourlyDatesPending は、まだ hourlyDates に移していない hourly のチェックの型 (ADR 0147。移したら消す。移していないのに消すと落ちる)。
var hourlyDatesPending = []string{
	"AccountSuspension", "ClientMismatch", "DestFanout", "EndpointDeniedSpike", "EndpointErrorSpike", "OIDCAssumeRole",
	"TrapHit", "WAFCollateral", "WAFLabelSpike", "WAFRuleShift",
}

// windowDatesAllowed は、hourly のチェックから windowDates に届いてよい関数 (注記だけに使う日・helper そのもの)。ここで辿るのをやめる。
var windowDatesAllowed = map[string]bool{
	"hourlyDates": true, "ownDates": true,
	"windowNeed":  true, // UserIPNeeds: 組の無い日の注記 (ADR 0131)。注記は窓の日だけ
	"UserIPNeeds": true,
}

// hourly のチェック (Cadence が Hourly) は、評価する日を hourlyDates で決める (ADR 0147。いつも前の日も評価する)。
// windowDates で日を決めると、前の日の終わりの時を次の日の run が収集したとき、その値を評価しない。
// 型のメソッドから、同じパッケージの関数と、同じ型のメソッドを辿り、windowDates に届けば落とす。
func TestHourlyChecksUseHourlyDates(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	funcs := map[string]*ast.FuncDecl{}              // 関数の名前 → 宣言
	methods := map[string]map[string]*ast.FuncDecl{} // 型 → メソッドの名前 → 宣言
	hourly := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- テストがパッケージの自分のファイルを読む
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil {
				funcs[fd.Name.Name] = fd
				continue
			}
			typ := recvType(fd)
			if methods[typ] == nil {
				methods[typ] = map[string]*ast.FuncDecl{}
			}
			methods[typ][fd.Name.Name] = fd
			if fd.Name.Name == "Cadence" && len(fd.Body.List) == 1 {
				if r, ok := fd.Body.List[0].(*ast.ReturnStmt); ok && len(r.Results) == 1 {
					if id, ok := r.Results[0].(*ast.Ident); ok && id.Name == "Hourly" {
						hourly[typ] = true
					}
				}
			}
		}
	}
	if len(hourly) == 0 {
		t.Fatal("hourly のチェックが見つからない")
	}
	reaches := func(typ string) bool {
		seen := map[string]bool{}
		var walk func(key string, fd *ast.FuncDecl) bool
		walk = func(key string, fd *ast.FuncDecl) bool {
			if seen[key] {
				return false
			}
			seen[key] = true
			hit := false
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok || hit {
					return !hit
				}
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					if fn.Name == "windowDates" {
						hit = true
					} else if g, ok := funcs[fn.Name]; ok && !windowDatesAllowed[fn.Name] {
						hit = walk(fn.Name, g)
					}
				case *ast.SelectorExpr:
					if m, ok := methods[typ][fn.Sel.Name]; ok && !windowDatesAllowed[fn.Sel.Name] {
						hit = walk(typ+"."+fn.Sel.Name, m)
					}
				}
				return !hit
			})
			return hit
		}
		for _, name := range sortedMapKeys(methods[typ]) {
			if windowDatesAllowed[name] {
				continue
			}
			if walk(typ+"."+name, methods[typ][name]) {
				return true
			}
		}
		return false
	}
	var bad, done []string
	for typ := range hourly {
		pending := slices.Contains(hourlyDatesPending, typ)
		switch r := reaches(typ); {
		case r && !pending:
			bad = append(bad, typ)
		case !r && pending:
			done = append(done, typ)
		}
	}
	sort.Strings(bad)
	sort.Strings(done)
	if len(bad) > 0 {
		t.Errorf("hourly のチェックが windowDates で日を決めている (hourlyDates を使う。ADR 0147): %v", bad)
	}
	if len(done) > 0 {
		t.Errorf("hourlyDates に移したチェックを hourlyDatesPending から消す: %v", done)
	}
}

func recvType(fd *ast.FuncDecl) string {
	e := fd.Recv.List[0].Type
	if s, ok := e.(*ast.StarExpr); ok {
		e = s.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// hourlyDates は再走査の始まりの日の前の日から、窓の終わりの日まで。ownDates (注記を出す日) は窓の日だけ。
func TestHourlyDates(t *testing.T) {
	at := func(day, h int) time.Time { return time.Date(2026, 10, day, h, 0, 0, 0, time.UTC) }
	for _, c := range []struct {
		w         collect.Window
		want, own string
	}{
		{collect.Window{From: at(22, 4), To: at(22, 5)}, "2026-10-21,2026-10-22", "2026-10-22"},
		{collect.Window{From: at(22, 0), To: at(22, 1), ScanFrom: at(21, 23)}, "2026-10-20,2026-10-21,2026-10-22", "2026-10-22"},
		{collect.Window{From: at(21, 23), To: at(22, 2)}, "2026-10-20,2026-10-21,2026-10-22", "2026-10-21,2026-10-22"},
		{collect.Window{From: at(22, 1), To: at(22, 1)}, "", ""},
	} {
		own := sortedMapKeys(ownDates(c.w))
		if c.want == "" {
			own = nil
		}
		if got := strings.Join(hourlyDates(c.w), ","); got != c.want || c.want != "" && strings.Join(own, ",") != c.own {
			t.Errorf("%+v: %s / %v, want %s / %s", c.w, got, own, c.want, c.own)
		}
	}
}
