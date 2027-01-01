FROM node:24-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node scripts ./scripts
RUN mkdir -p /state /output && chown node:node /state /output
USER node
VOLUME ["/state", "/output"]
CMD ["node","scripts/siem-forwarder.js"]
