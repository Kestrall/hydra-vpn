FROM alpine:3.22
RUN apk add --no-cache python3 openvpn wireguard-tools-wg nftables iproute2 curl tinyproxy ca-certificates tzdata iso-codes
COPY app /app
ENV HYDRA_DATA=/data HYDRA_MODE=container PYTHONDONTWRITEBYTECODE=1
VOLUME /data
EXPOSE 8080 1080 8888
HEALTHCHECK --interval=30s --timeout=5s CMD curl -s -o /dev/null http://127.0.0.1:8080/ || exit 1
CMD ["python3", "-u", "/app/main.py"]
