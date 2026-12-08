FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY server.js mailer.js proxycheck.js ./
COPY public ./public
ENV NODE_ENV=production DB_PATH=/data/accounts.db
CMD ["node", "server.js"]
