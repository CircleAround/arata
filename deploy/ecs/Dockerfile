# arata を ECS の定時のタスクで動かすイメージ (ADR 0156)。作り方は README.md。
#
# 取ってくる物は 3 つで、どれも版を固定する:
#   - 土台の Amazon Linux 2023: タグと digest。パッケージ (awscli-2 など) の版も、この土台の版で決まる (AL2023 はリポジトリが版ごとに固定)
#   - arata・aratam: fetch-release.sh が Release から取り、SHA256SUMS と署名を確かめて dist/ に置いた物
# 設定・秘密・アカウントの値は、イメージに入れない。
FROM public.ecr.aws/amazonlinux/amazonlinux:2023.12.20261219.0@sha256:9e9af0f7601231ecd771b27e649d6a6e857f3b527d269950c648cc5eaf4cfa1f

RUN dnf install -y --setopt=install_weak_deps=False awscli-2 jq tar gzip \
  && dnf clean all \
  && rm -rf /var/cache/dnf

COPY dist/arata dist/aratam /usr/local/bin/
COPY run-audit.sh /usr/local/bin/run-audit

# root で動かさない。書けるのは /work だけ (タスク定義が根を読み取り専用にし、/work に一時の置き場を付ける)。
# VOLUME は、その置き場の持ち主を arata にするために要る (Fargate は、イメージの側の持ち主を写す)
RUN chmod 0755 /usr/local/bin/arata /usr/local/bin/aratam /usr/local/bin/run-audit \
  && mkdir /work && chown 65532:65532 /work && chmod 0700 /work
VOLUME ["/work"]
ENV HOME=/work TMPDIR=/work
USER 65532:65532
WORKDIR /work

ENTRYPOINT ["/usr/local/bin/run-audit"]
