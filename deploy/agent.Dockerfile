FROM python:3.12-slim-bookworm AS agent
WORKDIR /app
COPY agent.py ./
ENTRYPOINT ["python", "-B", "-u", "agent.py"]
