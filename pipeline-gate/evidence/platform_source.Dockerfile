FROM airbyte/source-faker:7.2.2
COPY run_e2e.py platform_source.py /evidence/
ENV AIRBYTE_ENTRYPOINT="python /evidence/platform_source.py"
ENTRYPOINT ["python", "/evidence/platform_source.py"]
