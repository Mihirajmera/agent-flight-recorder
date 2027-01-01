# Base image pinned by digest; Dependabot proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python@sha256:305dcef4d002898941a92580ab0014cacecf6a6ea368abc9a9707cbf979e1c9d
COPY . $SRC/agent-flight-recorder
WORKDIR $SRC/agent-flight-recorder
COPY .clusterfuzzlite/build.sh $SRC/
