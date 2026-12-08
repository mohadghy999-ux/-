import type { Server as HttpServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { db } from './db.ts';
import { hashToken } from './security.ts';

interface AuthenticatedClient {
  ws: WebSocket;
  kind: 'user' | 'team';
  userId?: number;
  role?: string;
  teamSessionId?: number;
}

const clients = new Set<AuthenticatedClient>();

export function setupWebSocket(server: HttpServer): void {
  const wss = new WebSocketServer({ noServer: true });

  server.on('upgrade', (request, socket, head) => {
    const pathname = (request.url || '/').split('?')[0];
    if (pathname !== '/ws') {
      return;
    }
    wss.handleUpgrade(request, socket, head, (ws) => {
      wss.emit('connection', ws, request);
    });
  });

  wss.on('connection', (ws) => {
    const client: AuthenticatedClient = { ws, kind: 'user' };
    let authenticated = false;

    ws.on('message', async (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; token?: string; kind?: string };
        if (msg.type === 'auth' && typeof msg.token === 'string' && msg.token.length > 0) {
          const tokenHash = hashToken(msg.token);
          const now = new Date().toISOString();

          if (msg.kind === 'team') {
            const teamSession = await db.get<{ id: number }>(
              `SELECT id FROM team_sessions
               WHERE token_hash = ? AND revoked_at IS NULL AND expires_at > ?`,
              tokenHash,
              now
            );

            if (teamSession) {
              client.kind = 'team';
              client.teamSessionId = teamSession.id;
              client.role = 'team';
              authenticated = true;
              clients.add(client);
              ws.send(JSON.stringify({ type: 'auth:ok', role: 'team' }));
              return;
            }
          } else {
            const userSession = await db.get<{ user_id: number; role: string; status: string }>(
              `SELECT s.user_id, u.role, u.status
               FROM user_sessions s
               JOIN users u ON u.id = s.user_id
               WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?`,
              tokenHash,
              now
            );

            if (userSession && userSession.status === 'active') {
              client.kind = 'user';
              client.userId = userSession.user_id;
              client.role = userSession.role;
              authenticated = true;
              clients.add(client);
              ws.send(JSON.stringify({ type: 'auth:ok', role: userSession.role, userId: userSession.user_id }));
              return;
            }
          }
          ws.send(JSON.stringify({ type: 'auth:error', message: 'جلسة غير صالحة' }));
        }
      } catch {
        // Ignore malformed packets
      }
    });

    ws.on('close', () => {
      if (authenticated) {
        clients.delete(client);
      }
    });

    ws.on('error', () => {
      clients.delete(client);
    });
  });
}

export function broadcastSupportEvent(
  studentId: number,
  eventType: string,
  payload: unknown
): void {
  const data = JSON.stringify({ type: eventType, payload });
  for (const c of clients) {
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    const isAuthorized =
      c.kind === 'team' ||
      c.role === 'sheikh' ||
      (c.role === 'student' && c.userId === studentId);
    if (isAuthorized) {
      c.ws.send(data);
    }
  }
}

export function broadcastNotificationToUser(userId: number, notification: unknown): void {
  const data = JSON.stringify({ type: 'notification:new', payload: notification });
  for (const c of clients) {
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    if (c.kind === 'user' && c.userId === userId) {
      c.ws.send(data);
    }
  }
}

export function broadcastCommunityEvent(eventType: string, payload: unknown): void {
  const data = JSON.stringify({ type: eventType, payload });
  for (const c of clients) {
    if (c.ws.readyState !== WebSocket.OPEN) continue;
    c.ws.send(data);
  }
}
