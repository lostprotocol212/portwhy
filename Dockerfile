FROM node:22-alpine AS runtime
WORKDIR /app
COPY package.json LICENSE README.md server.json ./
COPY bin ./bin
COPY src ./src
COPY types ./types
COPY skills ./skills
RUN addgroup -S portwhy && adduser -S portwhy -G portwhy && chmod +x bin/portwhy.mjs
USER portwhy
ENTRYPOINT ["node", "/app/bin/portwhy.mjs"]
CMD ["--help"]
