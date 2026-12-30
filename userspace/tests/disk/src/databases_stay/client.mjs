// Asks for a piece of the file over each of its connections, over and over, and
// ends if one is not what the file has there or a connection is closed.
import { open } from "node:fs/promises";
import { Agent, get } from "node:http";

const PIECE = 64 << 10;
const CONNECTIONS = 8;
const file = await open(process.env.FILE);
const { size } = await file.stat();
const pieces = Math.floor(size / PIECE);
const agent = new Agent({ keepAlive: true, maxSockets: CONNECTIONS });
const sockets = new Set();
let count = 0;

function ask(number) {
    const headers = { "x-count": count };
    const options = { port: process.env.PORT, path: `/piece/${number}`, headers, agent };
    return new Promise((resolve, reject) => {
        const request = get(options, async (response) => {
            const parts = [];
            for await (const part of response) parts.push(part);
            resolve(Buffer.concat(parts));
        });
        request.on("socket", (socket) => sockets.add(socket));
        request.on("error", reject);
    });
}

async function work(first) {
    const wanted = Buffer.alloc(PIECE);
    for (let number = first; ; number = (number * 5 + 1) % pieces) {
        const [piece] = await Promise.all([
            ask(number),
            file.read(wanted, 0, PIECE, number * PIECE),
        ]);
        if (!piece.equals(wanted)) throw new Error(`piece ${number} is another`);
        if (sockets.size > CONNECTIONS) throw new Error("a connection was closed");
        count += 1;
    }
}

await Promise.all(Array.from({ length: CONNECTIONS }, (_, at) => work(at)));
