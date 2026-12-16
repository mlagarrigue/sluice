# sluice's endpoint for the QUIC Interop Runner. Build from the repository
# root, so that the interop module's replace directive finds the framework:
#
#   docker build -f interop/Dockerfile -t sluice-interop:local .
#
# The runtime image is the simulator's endpoint base, which provides
# /setup.sh and /wait-for-it.sh; the binary is static, so nothing else is
# installed on top of it. Both images are pinned by digest, so a release
# rebuilds the image it shipped; Dependabot moves the pins.
FROM golang:1.26-bookworm@sha256:23ce71337b726608afb1bc00986e630a05034a87a87ea1fc2cd1ae5cf33387eb AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY interop/go.mod interop/go.sum ./interop/
RUN cd interop && go mod download
COPY . .
RUN cd interop && CGO_ENABLED=0 go build -trimpath -o /endpoint ./cmd/endpoint

FROM martenseemann/quic-network-simulator-endpoint:latest@sha256:78d81987a522d543e0781f89c46954a6427588f891b52456f744391ac2b9909b
COPY --from=build /endpoint /endpoint
COPY --chmod=755 interop/run_endpoint.sh /run_endpoint.sh
ENTRYPOINT ["/run_endpoint.sh"]
