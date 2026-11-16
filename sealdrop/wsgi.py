"""WSGI entry point: gunicorn 'sealdrop.wsgi:app'."""

from werkzeug.middleware.proxy_fix import ProxyFix

from . import create_app

app = create_app()
# Trust one reverse proxy (Caddy / nginx) for client IP and https scheme.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
