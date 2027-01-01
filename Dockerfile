FROM node:24-alpine

ENV NODE_ENV=production \
    TRAP_HOST=0.0.0.0 \
    DASH_HOST=0.0.0.0 \
    TRAP_DATA_DIR=/data

WORKDIR /app
COPY --chown=node:node package.json LICENSE NOTICE ./
COPY --chown=node:node src ./src
COPY --chown=node:node scripts ./scripts

RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8088 9091
CMD ["node", "src/main.js"]
