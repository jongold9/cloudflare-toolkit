FROM python:3.14.11-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193 AS builder
WORKDIR /src
COPY . .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt \
    && pip install --no-cache-dir --prefix=/install --no-deps .

FROM python:3.14.11-alpine3.25@sha256:9d944bbbe74e157fd2489f44c5217fdf29c5edde90a11f1a99626570ae0ce193
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# pip is not needed at runtime and brings its own CVEs.
RUN pip uninstall -y --root-user-action=ignore pip
COPY --from=builder /install /usr/local
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["cft"]
# Loopback inside a container is unreachable from the host, so listen on all of the container's
# addresses. What keeps the page private is publishing the port on the host's loopback only:
# docker run -p 127.0.0.1:8080:8080
CMD ["web", "--host", "0.0.0.0"]
