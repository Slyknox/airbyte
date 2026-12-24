# syntax=docker/dockerfile:1
# check=skip=InvalidDefaultArgInFrom

# Puts pipeline-gate in front of any Airbyte destination image:
#
#   docker build --build-arg DESTINATION_IMAGE=airbyte/destination-postgres:3.0.24 -t destination-postgres-gated:3.0.24 .

ARG DESTINATION_IMAGE

# Destination images differ in Linux distribution and may have no Python, so the gate ships as a self-contained executable.
# It is built against an old glibc (2.31) because it runs only on that version or newer.
FROM python:3.13-bullseye AS gate
# Behind a proxy that re-signs HTTPS, add: --secret id=ca,src=/path/to/ca-bundle.crt
RUN --mount=type=secret,id=ca \
    if [ -f /run/secrets/ca ]; then export PIP_CERT=/run/secrets/ca; fi \
    && pip install --no-cache-dir pyinstaller==6.16.0 pynacl==1.6.2 pyyaml==6.0.3
WORKDIR /build
COPY pipeline_gate ./pipeline_gate
RUN printf 'import sys\nfrom pipeline_gate.cli import main\nsys.exit(main())\n' > pipeline-gate.py \
    && pyinstaller --add-data pipeline_gate/console.html:pipeline_gate --recursive-copy-metadata pynacl \
        --hidden-import _cffi_backend --onedir --noconfirm --log-level WARN pipeline-gate.py \
    && mkdir state

FROM ${DESTINATION_IMAGE}
COPY --from=gate /build/dist/pipeline-gate /opt/pipeline-gate
# Docker gives a new volume the ownership of the image's directory. Connectors run as uid 1000.
COPY --from=gate --chown=1000:0 --chmod=0770 /build/state /local/pipeline-gate
# Airbyte starts connectors with `eval "$AIRBYTE_ENTRYPOINT write ..."` and ignores ENTRYPOINT. The first line keeps the
# destination's own value; the second line replaces it.
ENV PIPELINE_GATE_DESTINATION="${AIRBYTE_ENTRYPOINT:?the base image does not set AIRBYTE_ENTRYPOINT}"
ENV AIRBYTE_ENTRYPOINT="/opt/pipeline-gate/pipeline-gate connector"
ENTRYPOINT ["/opt/pipeline-gate/pipeline-gate", "connector"]
