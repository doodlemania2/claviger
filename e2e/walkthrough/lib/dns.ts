// A one-zone DNS stub on loopback UDP for the enterprise single sign-on scene: it answers TXT queries
// from what the scene "published" and nothing else. The server under test asks it because the rig starts
// Claviger with CLAVIGER_SSO_DNS_SERVER pointing here; no real DNS is ever queried.
import { createSocket, type Socket } from "node:dgram";

export class DnsStub {
    /** name (lower case, no trailing dot) -> TXT values */
    readonly txt = new Map<string, string[]>();
    private sock?: Socket;

    constructor(readonly port: number) {}

    publish(name: string, value: string): void {
        const k = name.toLowerCase().replace(/\.$/, "");
        this.txt.set(k, [...(this.txt.get(k) ?? []).filter((v) => v !== value), value]);
    }

    listen(): Promise<void> {
        const sock = createSocket("udp4");
        this.sock = sock;
        sock.on("message", (msg, from) => {
            const out = this.answer(msg);
            if (out) sock.send(out, from.port, from.address);
        });
        return new Promise((ok, fail) => {
            sock.once("error", fail);
            sock.bind(this.port, "127.0.0.1", () => ok());
        });
    }

    close(): Promise<void> {
        return new Promise((ok) => (this.sock ? this.sock.close(() => ok()) : ok()));
    }

    private answer(q: Buffer): Buffer | null {
        if (q.length < 12 || q.readUInt16BE(4) !== 1) return null;
        // the question: labels, then type and class
        const labels: string[] = [];
        let off = 12;
        while (off < q.length && q[off] !== 0) {
            const n = q[off];
            if (n > 63) return null; // no compression in a question
            labels.push(q.subarray(off + 1, off + 1 + n).toString("latin1"));
            off += n + 1;
        }
        off += 1;
        if (off + 4 > q.length) return null;
        const qtype = q.readUInt16BE(off);
        const qend = off + 4;
        const values = qtype === 16 ? (this.txt.get(labels.join(".").toLowerCase()) ?? []) : [];

        const answers = values.map((v) => {
            const chunks: Buffer[] = [];
            for (let i = 0; i < v.length || i === 0; i += 255) {
                const s = Buffer.from(v.slice(i, i + 255), "utf8");
                chunks.push(Buffer.from([s.length]), s);
            }
            const rdata = Buffer.concat(chunks);
            const rr = Buffer.alloc(12);
            rr.writeUInt16BE(0xc00c, 0); // the name: a pointer to the question
            rr.writeUInt16BE(16, 2); // TXT
            rr.writeUInt16BE(1, 4); // IN
            rr.writeUInt32BE(1, 6); // TTL
            rr.writeUInt16BE(rdata.length, 10);
            return Buffer.concat([rr, rdata]);
        });

        const h = Buffer.alloc(12);
        h.writeUInt16BE(q.readUInt16BE(0), 0); // id
        h.writeUInt16BE(0x8400 | (q.readUInt16BE(2) & 0x0100), 2); // response, authoritative, recursion desired as asked
        h.writeUInt16BE(1, 4);
        h.writeUInt16BE(answers.length, 6);
        return Buffer.concat([h, q.subarray(12, qend), ...answers]);
    }
}
