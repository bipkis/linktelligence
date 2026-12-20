FROM nginx:1.27-alpine
COPY --chmod=0644 dashboard/index.html /usr/share/nginx/html/index.html
COPY --chmod=0644 dashboard/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 80
