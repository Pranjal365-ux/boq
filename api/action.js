"use strict";

// Stable single-segment endpoint for operations on a specific quotation/user.
// This avoids relying on catch-all URL parsing for nested Vercel function paths.
const handler = require("./[...path].js");

module.exports = async function (req, res) {
  const type = String(req.query?.type || "");
  const id = String(req.query?.id || "");
  const collection = type === "quote" ? "quotes" : type === "user" ? "users" : "";
  if (!collection || !/^[\w-]{1,100}$/.test(id)) {
    return res.status(400).json({ error: "Invalid action target." });
  }
  req.query = { ...req.query, path: [collection, id] };
  return handler(req, res);
};
