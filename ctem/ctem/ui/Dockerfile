FROM mirror.gcr.io/library/node:20-alpine AS builder

WORKDIR /app

COPY package.json ./
RUN --mount=type=cache,target=/root/.npm \
    npm config set maxsockets 2 && \
    npm config set fetch-retries 10 && \
    npm config set fetch-timeout 300000 && \
    npm install --no-audit --no-fund

COPY . .
RUN npm run build

FROM nginx:1.27-alpine

ENV UI_PORT=3000 \
    API_PORT=8000

COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx.conf.template /etc/nginx/nginx.template.conf

CMD ["sh", "-c", "sed -e \"s/__UI_PORT__/${UI_PORT:-3000}/g\" -e \"s/__API_PORT__/${API_PORT:-8000}/g\" /etc/nginx/nginx.template.conf > /etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'"]
