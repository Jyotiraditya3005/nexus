FROM nginxinc/nginx-unprivileged:1.30-alpine
USER root
RUN apk upgrade --no-cache
USER 101
COPY index.html app.js style.css /usr/share/nginx/html/
EXPOSE 8080
