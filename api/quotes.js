"use strict";
const withRoute = require("../lib/api-entry.js");
module.exports = withRoute(req => {
  const id = String(req.query?.id || "");
  return id && /^[\w-]{1,100}$/.test(id) ? ["quotes", id] : ["quotes"];
});
