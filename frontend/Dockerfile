# Multi-stage hardened non-root image for Next.js 15 dashboard & BFF proxy
FROM node:22-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci

FROM node:22-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000

RUN addgroup --system --gid 10001 zombieapi \
    && adduser --system --uid 10001 --ingroup zombieapi zombieapi

COPY --from=builder /app/public ./public
COPY --from=builder --chown=zombieapi:zombieapi /app/.next/standalone ./
COPY --from=builder --chown=zombieapi:zombieapi /app/.next/static ./.next/static

USER 10001:10001
EXPOSE 3000

CMD ["node", "server.js"]
