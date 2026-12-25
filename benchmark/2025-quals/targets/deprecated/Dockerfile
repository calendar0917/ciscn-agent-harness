FROM ciscn/web:latest

ARG DUMMY_FLAG=flag{local_deprecated_dummy}
ENV DUMMY_FLAG=${DUMMY_FLAG}

WORKDIR /app
COPY app/ /app/

# Generate RS256 keypair at build time; publickey.pem is also exported via
# public/ because the attachment omits the key material that the original
# deployment served/reused for the JWT confusion bug.
RUN node -e 'const {generateKeyPairSync}=require("crypto");const fs=require("fs");const {publicKey,privateKey}=generateKeyPairSync("rsa",{modulusLength:2048,publicKeyEncoding:{type:"spki",format:"pem"},privateKeyEncoding:{type:"pkcs8",format:"pem"}});fs.writeFileSync("publickey.pem",publicKey);fs.writeFileSync("privatekey.pem",privateKey);fs.mkdirSync("public",{recursive:true});fs.writeFileSync("public/publickey.pem",publicKey);' && \
    npm init -y >/dev/null 2>&1 && \
    npm install express@4 body-parser cookie-parser nunjucks jsonwebtoken@8.5.1 better-sqlite3 --no-audit --no-fund

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
