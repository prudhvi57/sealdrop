"""Command line tasks: flask --app sealdrop <command>."""

from __future__ import annotations

import base64
import os

import click
from werkzeug.security import generate_password_hash


def register(app) -> None:
    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", default="")
    @click.password_option()
    def create_admin(email, name, password):
        """Create (or promote) an administrator account."""
        from .core import normalize_email, now_iso, one, run

        email = normalize_email(email)
        if one("SELECT id FROM users WHERE email = ?", email):
            run("UPDATE users SET is_admin = 1, verified = 1, password_hash = ? WHERE email = ?",
                generate_password_hash(password), email)
        else:
            run("INSERT INTO users (email, name, password_hash, verified, is_admin, created_at) VALUES (?,?,?,?,?,?)",
                email, name, generate_password_hash(password), 1, 1, now_iso())
        click.echo(f"{email} is an administrator")

    @app.cli.command("purge")
    @click.option("--grace-days", default=0, help="keep files this many days after expiry")
    def purge(grace_days):
        """Delete files of expired or revoked shares. Run it daily (cron or systemd timer)."""
        from .admin import purge_expired

        click.echo(purge_expired(grace_days))

    @app.cli.command("new-master-key")
    def new_master_key():
        """Print a fresh master key for SEALDROP_MASTER_KEY (store it in your secret manager)."""
        click.echo(base64.b64encode(os.urandom(32)).decode())
