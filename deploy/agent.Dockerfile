FROM python:3.12-slim-bookworm AS agent
WORKDIR /app
COPY agent.py agent_inspection.py agent_storage.py backup_status.py ./
ENTRYPOINT ["python", "-B", "-u", "agent.py"]
