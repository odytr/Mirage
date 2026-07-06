# Stage 1 - build the Vue app with Vite
FROM node:20-alpine AS builder
WORKDIR /app

# Install dependencies first - separate layer so npm install is cached
# unless package.json changes.
COPY package.json ./
RUN npm install

# Copy source and build
COPY . .
RUN npm run build
# dist/ now contains the compiled SPA

# Stage 2 - serve the built assets with nginx
FROM nginx:alpine
COPY --from=builder /app/dist /app
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
