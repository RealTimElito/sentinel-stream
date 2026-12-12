# Node 22 (Jod) is Maintenance LTS through 2027-04-30.
# 22.24.0 is the 2026-12-09 security release on that line.
FROM node:22.24.0-alpine as build

WORKDIR /app

COPY package*.json ./
RUN npm install

COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/build /usr/share/nginx/html
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 3000

CMD ["nginx", "-g", "daemon off;"]

