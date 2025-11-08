from flask import Flask, jsonify, send_from_directory, request
from pathlib import Path
import os
import sys
import argparse
import socket
import logging

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# Configure JSON responses to ensure consistent behavior
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = False
app.config['JSON_SORT_KEYS'] = False


@app.route("/")
def serve_smoke_test():
    """
    Serve the generated smoke-test HTML file at the root endpoint.
    This allows the frontend UI preview to render without requiring Flask static folders.
    """
    base_dir = Path(__file__).resolve().parent
    filename = "test_index.html"
    file_path = base_dir / filename
    if not file_path.is_file():
        app.logger.error(f"Smoke test file not found: {file_path}")
        return "Smoke test file not found.", 404
    return send_from_directory(str(base_dir), filename)


@app.route("/api/health")
def health_check():
    """
    Health check endpoint returning JSON status.
    Used for automated monitoring and readiness probes.
    """
    return jsonify({"status": "ok"}), 200


def find_free_port():
    """
    Find a free port on localhost by binding to port 0.
    Returns an available port number.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


def parse_cli_args():
    """
    Parse command line arguments for host and port.
    """
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument(
        "--host",
        type=str,
        default="0.0.0.0",
        help="Host IP address to bind the server (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port number to bind the server (default: environment variable or random free port)",
    )
    args = parser.parse_args()
    return args.host, args.port


def get_server_port(cli_port: int | None) -> int:
    """
    Determine the port to run the server on.
    Priority:
    1. CLI argument --port
    2. Environment variable PREVIEW_SERVER_PORT
    3. Environment variable PORT
    4. Random free port
    """
    if cli_port is not None:
        return cli_port

    for env_var in ("PREVIEW_SERVER_PORT", "PORT"):
        port_str = os.getenv(env_var)
        if port_str:
            try:
                port = int(port_str)
                if 1 <= port <= 65535:
                    return port
                else:
                    app.logger.warning(f"Environment variable {env_var}={port} is out of valid port range.")
            except ValueError:
                app.logger.warning(f"Environment variable {env_var}={port_str} is not a valid integer.")

    return find_free_port()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )
    host, cli_port = parse_cli_args()
    port = get_server_port(cli_port)
    app.logger.info(f"Starting server on {host}:{port}")
    # Critical: debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)