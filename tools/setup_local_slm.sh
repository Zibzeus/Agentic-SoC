#!/usr/bin/env bash
set -euo pipefail

# Starts optional local Ollama profile and pulls the Q4_K_M GGUF build of
# fdtn-ai/Foundation-Sec-8B-Reasoning (~4.9 GB RAM vs ~16 GB FP16) for L1 triage.
COMPOSE_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/infra/docker/docker-compose.yml"
MODEL_TAG="${1:-hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q4_K_M-GGUF}"
ALIAS_NAME="${2:-foundation-sec-8b-reasoning}"

echo "Starting optional Ollama service (--profile local-slm)..."
docker compose -f "$COMPOSE_FILE" --profile local-slm up -d ollama

echo "Waiting for Ollama API..."
for _ in $(seq 1 30); do
  if docker exec agentic-soc-ollama-1 ollama list >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

echo "Pulling quantized model: $MODEL_TAG"
echo "Note: Q4_K_M fits comfortably in ~4.9 GB RAM on CPU-only hosts (~5-12 tok/s)."
docker exec agentic-soc-ollama-1 ollama pull "$MODEL_TAG"
docker exec agentic-soc-ollama-1 ollama cp "$MODEL_TAG" "$ALIAS_NAME" || true

echo ""
echo "Ready! In Agentic-Soc Web Console -> AI Models (Bifrost):"
echo "  1. Keep 'ollama' enabled with Base URL: http://ollama:11434"
echo "  2. Click 'Test & Fetch Models' or select 'ollama/$ALIAS_NAME' for L1 Agent Tier."
echo ""
echo "External / 9Router (OpenAI-compatible endpoint on LAN):"
echo "  Base URL: http://<HOST_LAN_IP>:11434/v1"
echo "  Model ID: $ALIAS_NAME"
