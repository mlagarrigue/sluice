# The Node contender in containers (study §1.4): two images, as for the
# code (§2.4). Build from the repository root, like the study's other images:
#
#   docker build -f comparison/node-express/Dockerfile --target standard-doc -t sluice-node-express:standard-doc .
#   docker build -f comparison/node-express/Dockerfile --target optimised-opt -t sluice-node-express:optimised-opt .
#
# dataloader-doc is the standard version's image running its variant "with" a
# DataLoader (CMP-25); dataloader-optimised-opt is the optimised image running
# the optimised variant "with", its batches on a time window. The Fastify
# contender (CMP-26) shares the folder, the packages and the two images:
# fastify-standard-doc and fastify-optimised-opt.
#
# standard-doc is Docker's guide for Node: the alpine Node image, the
# packages installed by npm ci without the development ones, NODE_ENV set to
# production, run as the image's node user. optimised-opt is the optimised
# version on a distroless Node image of the same Node release, nothing else
# in it, run as a user with no rights. Every image reads the contract's
# variables and listens on STUDY_LISTEN, 0.0.0.0:8443 by default here. Node
# has no API to make a certificate at startup, so the images carry one for a
# local run, made when they are built and named by STUDY_TLS_CERT and
# STUDY_TLS_KEY; a campaign names its own. The bases are pinned by digest.
FROM node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS cert
RUN apk add --no-cache openssl && mkdir /cert && \
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 \
      -subj /CN=study-contender -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
      -keyout /cert/key.pem -out /cert/cert.pem && chmod 644 /cert/key.pem /cert/cert.pem

FROM node:24-alpine@sha256:116b800c3754b440ee0aa3ed2f20f5bf3d99a554bfd9adeea09ea8017f6e85f5 AS standard-doc
ENV NODE_ENV=production
WORKDIR /usr/src/app
COPY comparison/node-express/package.json comparison/node-express/package-lock.json ./
RUN npm ci --omit=dev
COPY comparison/node-express/ ./
COPY --from=cert /cert /cert
ENV STUDY_LISTEN=0.0.0.0:8443 STUDY_TLS_CERT=/cert/cert.pem STUDY_TLS_KEY=/cert/key.pem
USER node
EXPOSE 8443
CMD ["node", "standard/server.js"]

FROM standard-doc AS dataloader-doc
CMD ["node", "dataloader/server.js"]

FROM standard-doc AS build-opt

FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:5fdb66b60fd1637afb585b529db7d4a3c58df77d6deecae93e6fb918844497fe AS optimised-opt
WORKDIR /app
COPY --from=build-opt /usr/src/app /app
COPY --from=cert /cert /cert
ENV STUDY_LISTEN=0.0.0.0:8443 STUDY_TLS_CERT=/cert/cert.pem STUDY_TLS_KEY=/cert/key.pem
EXPOSE 8443
CMD ["optimised/server.js"]

FROM optimised-opt AS dataloader-optimised-opt
CMD ["dataloader-optimised/server.js"]

FROM standard-doc AS fastify-standard-doc
CMD ["node", "fastify-standard/server.js"]

FROM optimised-opt AS fastify-optimised-opt
CMD ["fastify-optimised/server.js"]
