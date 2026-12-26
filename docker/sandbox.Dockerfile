# sandbox_provider: docker 的基底映像 ／ Base image for sandbox_provider: docker.
#   docker build -t vibeharness-sandbox:latest -f docker/sandbox.Dockerfile .
#
# 沙盒容器沒有網路，目標自己的相依套件必須預先裝進映像。
# 要加裝套件時，先以 --target installer 建置安裝階段，參見 README。最終沙盒不含 pip。
# For additional packages, build with --target installer first, as shown in the README. The runtime excludes pip.
#（目標的原始碼不會複製進去，執行時以唯讀方式掛載。）
# (The target's source is not copied in; it is mounted read-only at run time.)
#
# 基底映像以多架構 index digest 釘死（供應鏈強化）；升版時 tag 與 digest 一起改（Dependabot 的 docker 生態系會提議）：
# Base image pinned by its multi-arch index digest (supply-chain hardening); bump tag and digest together
# (Dependabot's docker ecosystem proposes bumps):
#   docker buildx imagetools inspect python:3.12-slim   （或 registry 回應的 docker-content-digest 標頭 ／ or the registry's docker-content-digest header）
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS installer

ENV PYTHONDONTWRITEBYTECODE=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# 以雜湊釘在與 requirements.lock 相同的版本，讓容器行為與 CI 一致。
# 重新產生 requirements.lock（見其檔頭）後，用 docker/sandbox-requirements.in 檔頭的指令重新產生這份雜湊鎖定檔。
# Hash-pinned to the same versions as requirements.lock so the container behaves like CI.
# After regenerating requirements.lock (see its header), regenerate the hashed lock with the command in the
# header of docker/sandbox-requirements.in.
COPY requirements-pip.txt /tmp/requirements-pip.txt
RUN python -m pip install --no-cache-dir --no-deps --only-binary=:all: --require-hashes -r /tmp/requirements-pip.txt \
    && rm /tmp/requirements-pip.txt
COPY docker/sandbox-requirements.txt /tmp/sandbox-requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/sandbox-requirements.txt \
    && rm /tmp/sandbox-requirements.txt

# 最終沙盒不保留安裝器、其內附相依套件或 ensurepip 的舊版 wheel。
# Leave the installer, its bundled dependencies and ensurepip's old wheel out of the runtime.
FROM installer AS runtime
RUN python -m pip uninstall -y pip \
    && rm -f /usr/local/lib/python*/ensurepip/_bundled/pip-*.whl \
    && python -c "import importlib.util; assert importlib.util.find_spec('pip') is None"

USER 65534:65534
