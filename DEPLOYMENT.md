# 🚀 SecureReview Agent — Google Cloud Run Deployment Notes

> **Status: not implemented.** This project has never been deployed to Cloud Run, and the repository contains no `Dockerfile`. An earlier version of this page was written as a step-by-step guide, but it was never run: its container command pointed at an object that does not exist (`agent.mcp_server:mcp.app`), so the container could not start. This page now lists what a cloud deployment would need, so that nobody follows instructions that were not tested.

---

## 1. What Changes in the Cloud

The project is designed to run on a developer machine next to Ollama. Running Ollama/Gemma inside a Cloud Run container is discouraged due to cold-start delays, memory limitations, and GPU costs, so a cloud deployment would have to use a hosted model:

*   Set `USE_LOCAL_MODEL=false`, `GEMINI_MODEL` (a current Gemini model ID) and `GEMINI_API_KEY`.
*   The code under review, after redaction, is then sent to the Gemini API. The "local-first" property is lost, and the report footer says so.
*   The configuration has only been written for the Gemini API with an API key. Vertex AI has not been tried.

---

## 2. What Is Missing

1.  **An HTTP entry point.** The MCP server speaks stdio only (`mcp.run()` in [agent/mcp_server.py](agent/mcp_server.py)), which suits an editor starting it as a local process. Cloud Run needs a process that listens on `$PORT`. FastMCP can serve MCP over HTTP, but this project does not configure or test that.
2.  **Authentication.** Neither the MCP tool nor the ADK playground has any. A public service would let anyone run reviews with your `GITHUB_TOKEN` and your model quota. Do not deploy with `--allow-unauthenticated`; require Cloud Run IAM authentication or put an authenticating proxy in front.
3.  **Secret handling.** `GITHUB_TOKEN` and `GEMINI_API_KEY` should come from Secret Manager (`--set-secrets`), not from `--set-env-vars`, where they are readable in the service configuration.
4.  **Sessions that survive a pause.** Human approval pauses the graph. The MCP server keeps each session in memory, so a paused review is lost if the instance is restarted or the answer reaches another instance.
5.  **A tested container image.** A `Dockerfile` has to be written and built. It only needs `requirements.txt` and the `agent/` package; tests and documentation do not belong in the image.

---

## 3. If You Try It

*   Build and run the container locally first, and run a review against the demo repository (`https://github.com/local-mock/test`) before deploying anything.
*   Keep the service private (point 2) and check in the Cloud Run logs that no source code is logged.
*   Update this page with the commands you actually ran.
