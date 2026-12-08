// Annotated tests for JS/TS rules in rules/endpoint-facts/unsupported.yaml.
// ruleid: fact.unsupported.js.fastify
import Fastify from 'fastify';
// ruleid: fact.unsupported.js.koa
import Koa from 'koa';
// ruleid: fact.unsupported.js.hono
import { Hono } from 'hono';
// ruleid: fact.unsupported.js.nextjs_api
import { NextResponse } from 'next/server';
// ruleid: fact.unsupported.js.graphql
import { ApolloServer } from '@apollo/server';

// ok: fact.unsupported.js.nextjs_api
import Link from 'next/link';
// ok: fact.unsupported.js.fastify
import express from 'express';

export const refs = [Fastify, Koa, Hono, NextResponse, ApolloServer, Link, express];
