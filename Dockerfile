FROM node:26-alpine

ENV NODE_ENV=production \
    TRAP_HOST=0.0.0.0 \
    DASH_HOST=0.0.0.0 \
    TRAP_DATA_DIR=/data

WORKDIR /app
COPY --chown=node:node package.json LICENSE NOTICE ./
COPY --chown=node:node src ./src
COPY --chown=node:node scripts ./scripts

# The decoy log is written by the sidecar (user 10001). Either container may create the volume.
RUN mkdir -p /data /decoy-log && chown node:node /data && chown 10001:10001 /decoy-log
USER node
VOLUME ["/data"]
EXPOSE 8088 9091
CMD ["node", "src/main.js"]
