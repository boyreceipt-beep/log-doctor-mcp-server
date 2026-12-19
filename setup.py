from setuptools import setup

setup(
    name="log-doctor-mcp-server",
    version="1.0.0",
    description="MCP server + CLI for Claude/Cursor to analyse local log files: "
                "summarise, search, error clustering, timelines. Sandboxed, "
                "read-only, secrets redacted, pure stdlib, no API keys.",
    author="Fadhlur Rahman",
    url="https://github.com/boyreceipt-beep/log-doctor-mcp-server",
    py_modules=["log_doctor_mcp_server"],
    python_requires=">=3.8",
    entry_points={"console_scripts": ["log-doctor-mcp-server=log_doctor_mcp_server:main"]},
    license="MIT",
)
