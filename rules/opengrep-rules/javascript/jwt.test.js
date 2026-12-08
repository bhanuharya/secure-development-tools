const jwt = require("jsonwebtoken");

function badVerify(token, secret) {
  // ruleid: scp.javascript.jwt.expiry-not-checked
  return jwt.verify(token, secret, { algorithms: ["HS256"], ignoreExpiration: true });
}

function okVerify(token, secret) {
  // ok: scp.javascript.jwt.expiry-not-checked
  return jwt.verify(token, secret, { algorithms: ["HS256"], audience: "broker-api" });
}
