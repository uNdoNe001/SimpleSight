# SimpleSight frontend image (Phase 6 · SMPLSGHT-72).
# Build the SPA with Node, then serve the static assets with nginx, proxying /api to the API.
FROM node:20-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
