"""WSGI entry point for Gunicorn, Render, Railway, and PythonAnywhere."""

from app import app

application = app
