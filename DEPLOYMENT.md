# 🚀 SecureReview Agent — Google Cloud Run Deployment Guide

This guide explains how to package and deploy the SecureReview Agent to **Google Cloud Run** to expose code reviews and MCP tool endpoints serverlessly.

---

## 1. Cloud Architecture Overview

In a cloud deployment (like Cloud Run), running Ollama/Gemma locally inside the container is discouraged due to cold-start delays, memory limitations, and GPU costs. 

Instead, the production deployment is configured to switch LLM backends:
*   **Vertex AI API**: The ADK native Google models will be used (configured via `.env` setting `USE_LOCAL_MODEL=false`), which requires zero local model hosting and leverages Google's enterprise model infrastructure.

---

## 2. Docker Container Configuration

Create a `Dockerfile` in the root of the project to package the application:

```dockerfile
# Use official slim Python runtime
FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /app

# Copy dependency definitions
COPY requirements.txt .

# Install dependencies
RUN pip install --no-cache-dir -r requirements.txt
RUN pip install --no-cache-dir mcp pydantic-settings gunicorn fastapi uvicorn

# Copy project files
COPY agent/ ./agent/
COPY tests/ ./tests/
COPY README.md ARCHITECTURE.md ./

# Expose default FastAPI port
EXPOSE 8080

# Run FastAPI app exposing both ADK and MCP API interfaces
CMD ["uvicorn", "agent.mcp_server:mcp.app", "--host", "0.0.0.0", "--port", "8080"]
```

---

## 3. Step-by-Step Cloud Deployment

### Step A: Configure Google Cloud CLI
Initialize the CLI and authenticate with your GCP account:
```bash
gcloud init
gcloud auth login
```

### Step B: Enable Google Container Registry & Cloud Run APIs
```bash
gcloud services enable run.googleapis.com containerregistry.googleapis.com
```

### Step C: Build and Push Docker Container to GCR
Build the image locally and push it to your Google Container Registry:
```bash
# Tag structure: gcr.io/[PROJECT_ID]/secure-review-agent
gcloud builds submit --tag gcr.io/my-gcp-project-123/secure-review-agent
```

### Step D: Deploy to Google Cloud Run
Deploy the container with environment variables pointing to Vertex AI:
```bash
gcloud run deploy secure-review-agent \
    --image gcr.io/my-gcp-project-123/secure-review-agent \
    --platform managed \
    --region us-central1 \
    --allow-unauthenticated \
    --set-env-vars USE_LOCAL_MODEL=false,GEMINI_API_KEY=your-api-key-here
```

---

## 4. Scaling & Production Best Practices

1.  **Memory Allocations**: Set container memory limits to at least **2 GiB** to prevent Out-Of-Memory (OOM) exceptions during large code file analysis.
2.  **IAM Security Roles**: Ensure the Cloud Run service account has `roles/aiplatform.user` (Vertex AI User) if using Vertex AI APIs, or `Secret Manager Secret Accessor` to securely load API credentials.
3.  **Timeout Limits**: Set the Cloud Run request timeout to **300 seconds** to accommodate multi-agent execution times during complex human-in-the-loop cycles.
