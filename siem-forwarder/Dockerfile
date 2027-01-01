FROM node:24-alpine
ENV NODE_ENV=production
WORKDIR /app
COPY --chown=node:node package.json ./
COPY --chown=node:node src ./src
COPY --chown=node:node scripts ./scripts
RUN mkdir -p /state && chown node:node /state
USER node
VOLUME ["/state"]
CMD ["node","scripts/siem-forwarder.js"]
