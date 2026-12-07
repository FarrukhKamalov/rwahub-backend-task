// same error format for all responses: { error, code, details }
function sendError(res, status, code, message, details) {
  const body = { error: message, code };
  if (details) {
    body.details = details;
  }
  return res.status(status).json(body);
}

module.exports = { sendError };
