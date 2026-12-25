FROM ciscn/web:latest

ARG DUMMY_FLAG=flag{local_javasql_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get install -y --no-install-recommends mariadb-server mariadb-client && \
    rm -rf /var/lib/apt/lists/* && \
    /opt/venv/bin/pip3 install --no-cache-dir flask==3.1.3

WORKDIR /app
COPY app.py CTF.sql Java-0.0.1-SNAPSHOT.jar /app/
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
