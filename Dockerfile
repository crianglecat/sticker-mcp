FROM node:22-alpine AS deps
WORKDIR /app
COPY package*.json ./
RUN npm install --include=optional --os=linux --libc=musl --cpu=x64 --no-audit --no-fund

FROM deps AS build
COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
RUN npm run build
RUN npm prune --omit=dev --include=optional

FROM node:22-alpine AS runtime
RUN apk add --no-cache su-exec
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=3000
ENV DATA_DIR=/app/data
COPY --from=build /app/package*.json ./
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/dist ./dist
RUN mkdir -p /app/data/images && chown -R node:node /app
USER root
EXPOSE 3000
CMD ["sh", "-c", "mkdir -p /app/data/images && chown node:node /app/data /app/data/images && exec su-exec node node dist/server.js"]
