"""Annotated tests for Python rules in rules/endpoint-facts/unsupported.yaml."""
# ruleid: fact.unsupported.py.django
from django.urls import path
# ruleid: fact.unsupported.py.django
from rest_framework.decorators import api_view
# ruleid: fact.unsupported.py.tornado
import tornado.web
# ruleid: fact.unsupported.py.aiohttp
from aiohttp import web
# ruleid: fact.unsupported.py.sanic
from sanic import Sanic

# ok: fact.unsupported.py.aiohttp
from aiohttp import ClientSession
import grpc
import strawberry


def make_server():
    # ruleid: fact.unsupported.py.grpc
    srv = grpc.server(None)
    # ruleid: fact.unsupported.py.graphql
    schema = strawberry.Schema(query=object)
    return srv, schema


def make_client():
    # ok: fact.unsupported.py.grpc
    ch = grpc.insecure_channel("orders:50051")
    return ch, ClientSession
