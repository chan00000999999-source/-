const http = require('http');
const { WebSocketServer, WebSocket } = require('ws');
const server = http.createServer((req, res) => {
  res.writeHead(200, {'content-type':'text/plain; charset=utf-8'});
  res.end('PvZ DOOM multiplayer server is running.');
});
const wss = new WebSocketServer({ server });
const rooms = new Map();
const MAX_PLAYERS = 4;
const send = (ws, obj) => { if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj)); };
const roster = room => [...room.peers.values()].map(p => ({peer:p.id, presence:p.presence, isMe:false}));
function broadcastPeers(room) {
  for (const p of room.peers.values()) {
    const peers = roster(room).map(x => ({...x, isMe:x.peer===p.id}));
    send(p.ws, {t:'peers', peers});
  }
}
function removePeer(ws) {
  const room = ws.room, id = ws.peerId;
  if (!room || !id || !rooms.has(room.code)) return;
  const p = room.peers.get(id);
  if (!p) return;
  room.peers.delete(id); ws.room=null; ws.peerId=null;
  if (id === room.hostId) {
    for (const other of room.peers.values()) send(other.ws,{t:'room-closed',peer:id});
    rooms.delete(room.code);
    for (const other of room.peers.values()) { send(other.ws,{t:'peers',peers:[]}); other.ws.room=null; other.ws.peerId=null; }
    room.peers.clear();
  } else broadcastPeers(room);
  if (room.peers.size===0) rooms.delete(room.code);
}
function newCode(){let c;do{c=String(Math.floor(100000+Math.random()*900000));}while(rooms.has(c));return c;}
wss.on('connection', ws => {
  ws.on('message', raw => {
    let m; try { m=JSON.parse(raw.toString()); } catch { return; }
    if (m.t==='create' || m.t==='join') {
      if (ws.room) return send(ws,{t:'error',message:'이미 방에 접속해 있습니다.'});
      let room, code;
      if (m.t==='create') { code=newCode(); room={code,status:'lobby',hostId:null,peers:new Map()}; rooms.set(code,room); }
      else { code=String(m.code||''); room=rooms.get(code); if(!room)return send(ws,{t:'error',message:'그 방은 현재 존재하지 않습니다!'}); if(room.status!=='lobby')return send(ws,{t:'error',message:'이미 게임이 진행 중인 방입니다!'}); if(room.peers.size>=MAX_PLAYERS)return send(ws,{t:'error',message:'방이 가득 찼습니다! (최대 4명)'}); }
      const id=require('crypto').randomUUID();
      const host=m.t==='create'; if(host)room.hostId=id;
      const peer={id,ws,presence:{n:String(m.nick||'Player').slice(0,12),jt:Date.now(),host:host?1:0}};
      room.peers.set(id,peer); ws.room=room; ws.peerId=id;
      send(ws,{t:'joined',peer:id,code,host,peers:roster(room).map(x=>({...x,isMe:x.peer===id}))});
      broadcastPeers(room); return;
    }
    const room=ws.room, id=ws.peerId, peer=room&&room.peers.get(id);
    if(!room||!peer)return;
    if(m.t==='presence' && m.patch && typeof m.patch==='object') {
      const safe={}; for(const k of ['n','jt','x','z','jy','ya','pt','hp','mh','an','w','fc','rl','kn','gn','g','pr']) if(m.patch[k]!==undefined) safe[k]=m.patch[k];
      if(safe.n!==undefined)safe.n=String(safe.n).slice(0,12);
      peer.presence={...peer.presence,...safe}; broadcastPeers(room); return;
    }
    if(m.t==='emit' && typeof m.type==='string' && m.type.length<=24) {
      if(m.type==='evt' && m.data && m.data.k==='start' && id===room.hostId) room.status='game';
      const data=m.data;
      for(const p of room.peers.values()) send(p.ws,{t:'event',peer:id,type:m.type,data});
      return;
    }
    if(m.t==='leave') removePeer(ws);
  });
  ws.on('close',()=>removePeer(ws));
  ws.on('error',()=>removePeer(ws));
});
const interval=setInterval(()=>{for(const ws of wss.clients){if(ws.isAlive===false){ws.terminate();continue;}ws.isAlive=false;ws.ping();}},25000);
wss.on('close',()=>clearInterval(interval));
const port=process.env.PORT||3000;
server.listen(port,()=>console.log(`PvZ DOOM WebSocket server listening on ${port}`));
