# syntax=docker/dockerfile:1

FROM node:22-alpine AS builder

WORKDIR /usr/src/app

COPY package*.json tsconfig*.json ./
COPY packages/core/package.json ./packages/core/
COPY packages/rbac/package.json ./packages/rbac/
COPY packages/abac/package.json ./packages/abac/
COPY packages/masking/package.json ./packages/masking/
COPY packages/audit/package.json ./packages/audit/
COPY packages/postgres/package.json ./packages/postgres/
COPY cli/package.json ./cli/
COPY examples/express-reference-app/package.json ./examples/express-reference-app/

RUN npm ci

COPY packages ./packages
COPY cli ./cli
COPY examples ./examples
COPY migrations ./migrations

RUN npm run typecheck && npm run build

FROM node:22-alpine AS runner

WORKDIR /usr/src/app

RUN addgroup -S trustledger && adduser -S trustledger -G trustledger

COPY --from=builder /usr/src/app/package*.json ./
COPY --from=builder /usr/src/app/node_modules ./node_modules
COPY --from=builder /usr/src/app/dist ./dist
COPY --from=builder /usr/src/app/migrations ./migrations
COPY --from=builder /usr/src/app/packages ./packages
COPY --from=builder /usr/src/app/examples ./examples

ENV NODE_ENV=production
ENV PORT=3000

RUN chown -R trustledger:trustledger /usr/src/app
USER trustledger

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3000) + '/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/examples/express-reference-app/src/server.js"]
