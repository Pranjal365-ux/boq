"use strict";

const handler = require("./api-handler.js");

module.exports = route => async (req, res) => {
  const segments = typeof route === "function" ? route(req) : route;
  if (!Array.isArray(segments) || segments.some(segment => typeof segment !== "string" || !segment)) {
    return res.status(400).json({ error: "Invalid API route." });
  }
  req.query = { ...(req.query || {}), path: segments };
  return handler(req, res);
};
