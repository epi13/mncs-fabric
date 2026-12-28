#!/usr/bin/env bash
# Install the compatibility client from immutable sources, never editable main.
set -euo pipefail
fabric=$(cd "$(dirname "$0")/../.." && pwd)
control=${MNCS_CONTROL_ROOT:-$fabric/../mncs-control-mcp}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/client" "$tmp/control"
git -C "$fabric" archive 6c5c7a6957015d2679f5d2e52ef0d572d9aa1d0f pyproject.toml LICENSE README.md src | tar -x -C "$tmp/client"
case ${1:-} in
    --control)
        git -C "$control" archive 4bef2452e00efd37f875d74544b4677e52d3f401 pyproject.toml LICENSE README.md src scripts/run-tunnel.sh | tar -x -C "$tmp/control"
        python="$control/.venv/bin/python"
        uv pip install --python "$python" --reinstall-package mncs-fabric --reinstall-package mncs-control-mcp "$tmp/client" "$tmp/control"
        install -Dm755 "$tmp/control/scripts/run-tunnel.sh" "$HOME/.local/share/mncs-control-mcp/run-tunnel.sh"
        ;;
    --user)
        python=python3
        python3 -m pip install --user --no-deps --force-reinstall "$tmp/client"
        ;;
    *)
        python=${1:?pass a venv Python executable, --user or --control}
        uv pip install --python "$python" --reinstall-package mncs-fabric "$tmp/client"
        ;;
esac
"$python" -c 'from mncs_fabric import FabricClient, __version__; print("Fabric client", __version__)'
