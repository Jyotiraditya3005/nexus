# The official image runs as root on port 80; this makes it run as nginx (101) on 8080.
FROM nginx:1.30-alpine
RUN apk upgrade --no-cache && sed -i 's,listen  *80;,listen 8080;,' /etc/nginx/conf.d/default.conf && sed -i -e '/^user /d' -e 's,^pid .*,pid /tmp/nginx.pid;,' -e 's,^http {,http { client_body_temp_path /tmp/client_temp; proxy_temp_path /tmp/proxy_temp; fastcgi_temp_path /tmp/fastcgi_temp; uwsgi_temp_path /tmp/uwsgi_temp; scgi_temp_path /tmp/scgi_temp;,' /etc/nginx/nginx.conf
USER 101
COPY index.html app.js style.css /usr/share/nginx/html/
EXPOSE 8080
