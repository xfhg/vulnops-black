ARG EGRESS
ARG WORKER
FROM ${EGRESS} AS policy
FROM ${WORKER}
COPY --from=policy /usr/local/bin/artex-egress-proxy /usr/local/bin/
COPY --chown=10001:10001 recorder.py /opt/recorder.py
USER 10001:10001
ENTRYPOINT ["/usr/bin/python3", "-I", "-B", "/opt/recorder.py"]
