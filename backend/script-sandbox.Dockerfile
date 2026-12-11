FROM python:3.12-slim

RUN groupadd -g 10001 dwmon-script \
    && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin dwmon-script \
    && groupadd -g 10002 dwmon-untrusted \
    && useradd -u 10002 -g 10002 -M -s /usr/sbin/nologin dwmon-untrusted \
    && mkdir -p /app/app/script_runtime /run/dwmon-script-sandbox \
    && chown 0:10001 /run/dwmon-script-sandbox \
    && chmod 0750 /run/dwmon-script-sandbox

WORKDIR /app
COPY app/script_runtime/__init__.py app/script_runtime/sandbox.py /app/app/script_runtime/
RUN chmod -R a-w /app

USER 0:10001
ENV PYTHONUNBUFFERED=1
CMD ["python3", "-I", "/app/app/script_runtime/sandbox.py", "--socket", "/run/dwmon-script-sandbox/sandbox.sock", "--child-uid", "10002", "--child-gid", "10002", "--socket-gid", "10001"]
