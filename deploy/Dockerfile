# Pinned official inputs. No target, tests, operator runner, keys or build tools
# are copied into any image layer. Change pins only after upstream verification.
FROM ghcr.io/astral-sh/uv@sha256:f459f6f73a8c4ef5d69f4e6fbbdb8af751d6fa40ec34b39a1ab469acd6e289b7 AS uv
FROM python@sha256:d13fa0424035d290decef3d575cea23d1b7d5952cdf429df8f5542c71e961576 AS dependencies
COPY --from=uv /uv /usr/local/bin/uv
COPY deploy/requirements.txt /build/requirements.txt
RUN uv pip install --python /usr/local/bin/python --prefix /runtime --require-hashes --only-binary :all: --no-deps -r /build/requirements.txt
FROM python@sha256:d13fa0424035d290decef3d575cea23d1b7d5952cdf429df8f5542c71e961576
COPY --from=dependencies /runtime /usr/local
COPY src/eitl /usr/local/lib/python3.14/site-packages/eitl
RUN test ! -e /usr/local/lib/python3.14/site-packages/eitl/execution.py && \
    test ! -e /usr/local/lib/python3.14/site-packages/eitl/blacksand.py && \
    test ! -e /usr/local/lib/python3.14/site-packages/eitl/operator && \
    rm -rf /usr/local/lib/python3.14/ensurepip /usr/local/lib/python3.14/site-packages/pip* /usr/local/bin/pip* && \
    mkdir -p /state && chmod 755 /state
USER 10001:10001
WORKDIR /state
ENTRYPOINT ["python", "-I", "-B", "-m", "eitl.runtime"]
