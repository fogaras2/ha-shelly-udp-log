ARG BUILD_FROM
FROM ${BUILD_FROM}

RUN apk add --no-cache python3 tzdata

COPY run.py shelly_mgr.py index.html /app/
WORKDIR /app

# s6 nélkül, közvetlenül indul, így megkapja a Supervisor környezeti változóit (TZ, SUPERVISOR_TOKEN)
ENTRYPOINT ["python3", "-u", "/app/run.py"]
CMD []
