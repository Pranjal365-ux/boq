"use strict";

const withRoute = require("../lib/api-entry.js");

module.exports = withRoute(req => {
  const path = req.query?.path;
  if (Array.isArray(path) && path.length) return path;
  if (typeof path === "string" && path) return path.replace(/^\/?api\/?/, "").split("/").filter(Boolean);
  const pathname = new URL(req.url || "/", `https://${req.headers.host || "localhost"}`).pathname;
  return pathname.replace(/^\/?api\/?/, "").split("/").filter(Boolean);
});
