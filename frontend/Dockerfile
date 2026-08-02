# Sentinel frontend — Phase 11 (§10.11) full-stack Docker image.
#
# Same registry-access caveat as backend/Dockerfile: not buildable in this
# sandbox (no Docker Hub access), but correct and ready for any environment
# that can pull `node:20-alpine`. Local dev/testing here runs the frontend
# directly via `npm run dev` (see README).
FROM node:20-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install

FROM node:20-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_API_BASE_URL is baked in at build time by Next.js; override
# via build-arg for non-default backend locations.
ARG NEXT_PUBLIC_API_BASE_URL=http://localhost:8000
ENV NEXT_PUBLIC_API_BASE_URL=${NEXT_PUBLIC_API_BASE_URL}
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json

EXPOSE 3000

CMD ["npm", "run", "start", "--", "--hostname", "0.0.0.0", "--port", "3000"]
