// Sends the piece of the file that a request names, and says how many answers
// the client had.
import { open } from "node:fs/promises";
import { createServer } from "node:http";

const PIECE = 64 << 10;
const file = await open(process.env.FILE);
let count = 0;
const server = createServer(async (request, response) => {
    const [, what, number] = request.url.split("/");
    if (what === "count") {
        response.end(`${count}`);
        return;
    }
    count = Number(request.headers["x-count"]);
    const piece = Buffer.alloc(PIECE);
    await file.read(piece, 0, PIECE, number * PIECE);
    response.end(piece);
});
server.keepAliveTimeout = 0;
server.listen(process.env.PORT, "127.0.0.1");
