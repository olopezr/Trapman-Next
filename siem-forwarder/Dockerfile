FROM node:26-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node scripts ./scripts
# /data too: a forwarder that starts first must not leave the shared volume to root.
RUN mkdir -p /data /state /output && chown node:node /data /state /output
USER node
VOLUME ["/state", "/output"]
CMD ["node","scripts/siem-forwarder.js"]
