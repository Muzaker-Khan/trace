/** An error whose message is safe to show the caller. Anything else that
 *  reaches the error handler is reported as "internal error" and logged. */
export class HttpError extends Error {
  status: number;
  code: string;

  constructor(status: number, message: string, code = "error") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export const badRequest = (message: string) => new HttpError(400, message, "bad_request");
export const notFound = (message: string) => new HttpError(404, message, "not_found");
export const forbidden = (message: string, code = "forbidden") => new HttpError(403, message, code);
/** A service TRACE depends on (scanner, engine, gateway) didn't answer. */
export const upstream = (message: string) => new HttpError(502, message, "upstream");
