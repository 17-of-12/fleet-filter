# Apache prefork + mod_php (libphp) for GHSA-q3c8-9r63-7m6r
# Build context: repository root (needs build/out28 and build/out29)
FROM debian:trixie
ARG PHP_SO=libphp28.so
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    apache2 ca-certificates curl netcat-openbsd procps python3 gdb file binutils \
 && rm -rf /var/lib/apt/lists/*
COPY build/out28/libphp.so /usr/lib/apache2/modules/libphp28.so
COPY build/out29/libphp.so /usr/lib/apache2/modules/libphp29.so
COPY build/out28/opcache.so /opt/php/opcache28.so
COPY build/out29/opcache.so /opt/php/opcache29.so
RUN mkdir -p /opt/php/etc /var/www/html
COPY docker/config/modphp.ini /opt/php/etc/php.ini
RUN printf 'LoadModule php_module /usr/lib/apache2/modules/%s\n' "$PHP_SO" > /etc/apache2/mods-available/php.load \
 && ln -sf /etc/apache2/mods-available/php.load /etc/apache2/mods-enabled/php.load \
 && printf '<FilesMatch \\.php$>\n    SetHandler application/x-httpd-php\n</FilesMatch>\n' > /etc/apache2/mods-available/php.conf \
 && ln -sf /etc/apache2/mods-available/php.conf /etc/apache2/mods-enabled/php.conf
RUN a2dismod mpm_event mpm_worker >/dev/null 2>&1 || true; a2enmod mpm_prefork mime include >/dev/null 2>&1 || true
RUN rm -f /etc/apache2/sites-enabled/* && printf '<VirtualHost *:80>\n  DocumentRoot /var/www/html\n  <Directory /var/www/html>\n    AllowOverride None\n    Require all granted\n  </Directory>\n  ErrorLog /var/log/apache2/error.log\n  CustomLog /var/log/apache2/access.log combined\n</VirtualHost>\n' > /etc/apache2/sites-enabled/000-default.conf
RUN echo 'ServerName localhost' > /etc/apache2/conf-available/servername.conf && ln -sf /etc/apache2/conf-available/servername.conf /etc/apache2/conf-enabled/servername.conf
EXPOSE 80
CMD ["apachectl","-D","FOREGROUND"]
