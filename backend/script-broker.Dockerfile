FROM python:3.12-slim

RUN pip install --no-cache-dir pydantic httpx \
    && groupadd -g 10001 dwmon-script \
    && useradd -u 10001 -g 10001 -M -s /usr/sbin/nologin dwmon-script \
    && mkdir -p /app/app/script_runtime /app/app/security /run/dwmon-script-runner /run/dwmon-script-sandbox /var/lib/dwmon-script-broker \
    && chown 10001:10001 /run/dwmon-script-runner /run/dwmon-script-sandbox /var/lib/dwmon-script-broker \
    && chmod 0750 /run/dwmon-script-runner /run/dwmon-script-sandbox \
    && chmod 0700 /var/lib/dwmon-script-broker

WORKDIR /app
COPY app/script_runtime /app/app/script_runtime
COPY app/security/__init__.py app/security/ssrf.py /app/app/security/
RUN chmod -R a-w /app

USER 10001:10001
ENV PYTHONUNBUFFERED=1
CMD ["python3", "-m", "app.script_runtime.runner", "--sandbox-socket", "/run/dwmon-script-sandbox/sandbox.sock", "--scratch", "/var/lib/dwmon-script-broker", "--socket", "/run/dwmon-script-runner/runner.sock"]
