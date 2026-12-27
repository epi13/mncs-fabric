-- Persistent projections and immutable transition history. The runtime holds
-- BEGIN IMMEDIATE through the entire event and commits before frame emission.
CREATE TABLE IF NOT EXISTS archive(id TEXT PRIMARY KEY, origin TEXT, token TEXT, public TEXT);
CREATE TABLE IF NOT EXISTS identity(controller TEXT PRIMARY KEY,revision INTEGER);
CREATE TABLE IF NOT EXISTS nodes(
 id TEXT PRIMARY KEY, member TEXT NOT NULL, enabled INTEGER NOT NULL,
 generation INTEGER DEFAULT 0, link INTEGER DEFAULT 0, sid TEXT,
 seen INTEGER DEFAULT 0, description TEXT, direct INTEGER DEFAULT 0,
 probing TEXT, probe_at INTEGER DEFAULT 0, revoked INTEGER DEFAULT 0, mode TEXT DEFAULT 'ACTIVE'
);
CREATE TABLE IF NOT EXISTS replay(id TEXT PRIMARY KEY, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS uploads(
 id TEXT PRIMARY KEY,bundle TEXT,archive TEXT,total INTEGER,block INTEGER,n INTEGER,
 pos INTEGER DEFAULT 0,bytes INTEGER DEFAULT 0,done INTEGER DEFAULT 0,created INTEGER);
CREATE TABLE IF NOT EXISTS parts(
 upload TEXT REFERENCES uploads(id) ON DELETE CASCADE, seq INTEGER,data TEXT,
 PRIMARY KEY(upload,seq));
CREATE TABLE IF NOT EXISTS jobs(
 id TEXT PRIMARY KEY, origin TEXT NOT NULL, dedup TEXT NOT NULL, binding TEXT NOT NULL,
 worker TEXT REFERENCES nodes(id), args TEXT NOT NULL, upload TEXT REFERENCES uploads(id),
 phase INTEGER NOT NULL CHECK(phase BETWEEN 1 AND 8), seq INTEGER DEFAULT 0,
 created INTEGER NOT NULL, expires INTEGER NOT NULL, command TEXT, result TEXT,
 reason TEXT, UNIQUE(origin,dedup));
CREATE UNIQUE INDEX IF NOT EXISTS slot ON jobs(worker) WHERE phase<=5;
CREATE TABLE IF NOT EXISTS history(
 idx INTEGER PRIMARY KEY, job TEXT, phase INTEGER, at INTEGER, reason TEXT);
CREATE TRIGGER IF NOT EXISTS create_job AFTER INSERT ON jobs BEGIN
 INSERT INTO history(job,phase,at) VALUES(NEW.id,NEW.phase,unixepoch());
END;
CREATE TRIGGER IF NOT EXISTS change_job AFTER UPDATE OF phase ON jobs WHEN NEW.phase<>OLD.phase BEGIN
 INSERT INTO history(job,phase,at,reason) VALUES(NEW.id,NEW.phase,unixepoch(),NEW.reason);
END;
CREATE TEMP TABLE input(kind INTEGER,peer TEXT,link INTEGER,b TEXT);
CREATE TEMP TABLE output(body TEXT,wait INTEGER DEFAULT 0);
CREATE TEMP TABLE answer(payload TEXT,err TEXT);
CREATE TEMP TABLE send(type TEXT,rid TEXT,job TEXT,payload TEXT);
CREATE TEMP TABLE msg(body TEXT);
CREATE TEMP VIEW clock AS SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now') AS stamp,
 strftime('%Y-%m-%dT%H:%M:%fZ','now','+120 seconds') AS expiry,
 (SELECT controller FROM identity) AS controller;
CREATE TEMP VIEW req AS SELECT kind,peer,link,b,b->>'request_id' rid,b->>'client_identity' client,
 b->>'operation' op,b->'arguments' a,b->>'message_type' type,b->'payload' payload,
 b->'payload'->'description' description FROM input;
CREATE TEMP VIEW live AS SELECT *,step6(7,0,enabled AND NOT revoked AND mode='ACTIVE' AND (link>0 OR direct) AND description IS NOT NULL,
 1,unixepoch()-seen,CASE WHEN link>0 THEN 25 ELSE 300 END) fresh FROM nodes;
CREATE TEMP VIEW fleet AS SELECT id, fresh,
 json_object('worker_id',id,'membership_id',member,'membership_status',CASE WHEN revoked OR NOT enabled THEN 'REVOKED' ELSE 'ENROLLED' END,
 'administrative_state',mode,'availability',CASE WHEN mode<>'ACTIVE' THEN 'UNAVAILABLE' WHEN fresh THEN 'AVAILABLE' WHEN seen=0 AND NOT revoked THEN 'UNKNOWN' ELSE 'UNAVAILABLE' END,
 'available',json(CASE WHEN fresh THEN 'true' ELSE 'false' END),
 'transport',CASE WHEN link>0 OR NOT direct THEN 'worker-initiated-tls-rendezvous' ELSE 'tls-mutual-authenticated' END,
 'session_id',sid,'session_generation',generation,'liveness',CASE WHEN fresh THEN 'FRESH' ELSE 'STALE' END,
 'last_seen',strftime('%Y-%m-%dT%H:%M:%SZ',seen,'unixepoch'),
 'observation_source','worker-observed','capability_inventory_status',CASE WHEN fresh THEN 'CURRENT' ELSE 'STALE' END,
 'capability_observation_fresh',json(CASE WHEN fresh THEN 'true' ELSE 'false' END),
 'description_identity',description->>'description_identity','worker_service_version',description->>'worker_service_version',
 'capabilities',json(COALESCE((SELECT json_group_array(cap) FROM (
 SELECT 'os:'||(description->>'$.node.os') cap UNION SELECT 'arch:'||(description->>'$.node.architecture')
 UNION SELECT 'python' WHERE description->>'$.node.python_version' IS NOT NULL
 UNION SELECT 'python:'||substr(description->>'$.node.python_version',1,4)
 UNION SELECT 'tool:'||key FROM json_each(description,'$.node.tools')
 UNION SELECT 'libc:'||(description->>'$.node.platform.libc')
 UNION SELECT 'shell:'||value FROM json_each(description,'$.node.platform.shells')
 UNION SELECT 'emulation:'||value FROM json_each(description,'$.node.platform.emulated_arches')
 UNION SELECT 'runtime:'||value FROM json_each(description,'$.node.platform.wasm_runtimes')
 UNION SELECT 'kernel:ebpf' WHERE description->>'$.node.platform.has_ebpf'=1
 UNION SELECT 'kernel:btf' WHERE description->>'$.node.platform.has_btf'=1
 UNION SELECT 'runtime:wasm' WHERE description->>'$.node.platform.has_wasm'=1
 UNION SELECT 'compiler:ptx' WHERE description->>'$.node.platform.has_ptx'=1
 UNION SELECT 'accel:'||(description->>'$.node.platform.accel') WHERE description->>'$.node.platform.accel' NOT IN ('','none','unknown')
 UNION SELECT 'accelerator:cuda' WHERE description->>'$.node.platform.accel'='cuda'
 UNION SELECT 'cuda:compute-'||(description->>'$.node.platform.cuda_major')||'-'||(description->>'$.node.platform.cuda_minor') WHERE description->>'$.node.platform.accel'='cuda'
 UNION SELECT 'init:'||(description->>'$.node.platform.init')
 ) WHERE cap IS NOT NULL),'[]')),'concurrency_limit',1) row FROM live WHERE enabled;
CREATE TEMP VIEW summary AS SELECT json_object('outcome','PASS','controller_id',controller,
 'workers',json((SELECT json_group_array(json(row) ORDER BY id) FROM fleet)),
 'worker_count',(SELECT count(*) FROM fleet),'service','native-mncs','fleet_authority','persistent-controller') body FROM clock;
CREATE TEMP VIEW work AS SELECT *,json_object('work_id',id,'worker_id',worker,
 'job_id',args->>'$.plan.job_id','result_available',json(CASE WHEN result IS NULL THEN 'false' ELSE 'true' END),
 'persistent',json('true'),'attempt',1,'submitted_at',strftime('%Y-%m-%dT%H:%M:%SZ',created,'unixepoch'),
 'state',CASE phase WHEN 6 THEN 'COMPLETED' WHEN 7 THEN 'FAILED' WHEN 8 THEN 'FAILED'
 WHEN 1 THEN 'QUEUED' WHEN 4 THEN 'QUEUED' ELSE 'RUNNING' END,'reason',reason,'result',json(result)) public FROM jobs;
CREATE TEMP TRIGGER boot AFTER INSERT ON input WHEN NEW.kind=0 BEGIN
 INSERT OR IGNORE INTO identity VALUES(NEW.b->>'controller',1);
 SELECT CASE WHEN (SELECT count(*) FROM identity)<>1 OR (SELECT revision FROM identity)<>1
 THEN RAISE(ABORT,'state authority mismatch') END;
 UPDATE nodes SET enabled=0,seen=0,link=0,sid=NULL,probing=NULL,probe_at=0;
 INSERT INTO nodes(id,member,enabled,direct,generation)
 SELECT value->>'name',value->>'member',1,value->>'direct_pin' IS NOT NULL,coalesce(value->>'generation',0)
 FROM json_each(NEW.b,'$.workers') WHERE true ON CONFLICT(id) DO UPDATE SET
 enabled=1,direct=excluded.direct,generation=max(generation,excluded.generation)
 WHERE nodes.member=excluded.member;
 SELECT CASE WHEN (SELECT count(*) FROM nodes WHERE enabled)<>json_array_length(NEW.b,'$.workers')
 THEN RAISE(ABORT,'ambiguous membership') END;
 UPDATE jobs SET phase=CASE WHEN phase=4 AND upload IS NULL AND expires>=unixepoch() THEN 4 ELSE step6(6,phase,0,1,max(0,unixepoch()-created),expires-created) END,command=NULL,seq=0,
 reason=CASE WHEN phase=5 THEN 'UNKNOWN: interrupted after dispatch; manual reconciliation required'
 WHEN expires<unixepoch() THEN 'expired before recovery' END WHERE phase<=5;
 INSERT INTO output VALUES('{}',0);
END;

CREATE TEMP VIEW routing AS SELECT *,step6(1,kind,CASE op
 WHEN 'controller.status' THEN 1 WHEN 'controller.doctor' THEN 1 WHEN 'fleet.doctor' THEN 14
 WHEN 'fleet.list' THEN 2 WHEN 'fleet.status' THEN 3 WHEN 'worker.status' THEN 3 WHEN 'worker.observations' THEN 3
 WHEN 'fleet.refresh' THEN 4 WHEN 'execution.bundle.begin' THEN 5
 WHEN 'execution.bundle.chunk' THEN 6 WHEN 'execution.bundle.commit' THEN 7
 WHEN 'execution.submit' THEN 8 WHEN 'execution.dispatch' THEN 9
 WHEN 'execution.status' THEN 10 WHEN 'execution.result' THEN 11
 WHEN 'execution.list' THEN 12
 WHEN 'worker.drain' THEN 16 WHEN 'worker.resume' THEN 17 WHEN 'worker.quarantine' THEN 18 WHEN 'worker.revoke' THEN 15 ELSE 0 END,
 b->>'schema_version'='mncs-fabric.service-request.v0.1' AND json_type(b,'$.arguments')='object'
 AND length(CAST(a AS BLOB))<=65536 AND (SELECT count(*) FROM json_each(a))<=32
 AND (SELECT count(*) FROM json_each(b))=7 AND length(client) BETWEEN 1 AND 128
 AND client NOT GLOB '*[^a-zA-Z0-9._:-]*' AND rid=digest(canon(json_remove(b,'$.request_id')))
 AND unixepoch(b->>'expires_at','subsec')>=unixepoch('subsec')
 AND unixepoch(b->>'created_at','subsec')<=unixepoch('subsec')+1,
 max(0,CAST((unixepoch('subsec')-unixepoch(b->>'created_at','subsec'))*1000 AS INTEGER)),
 CAST(round((unixepoch(b->>'expires_at','subsec')-unixepoch(b->>'created_at','subsec'))*1000) AS INTEGER)) route
 FROM req;
CREATE TEMP TABLE local AS SELECT * FROM routing LIMIT 0;
CREATE TEMP VIEW upload_req AS SELECT *,a->>'transfer_id' uid,a->>'bundle_identity' bid,
 a->>'archive_identity' aid,a->>'total_bytes' total,a->>'chunk_bytes' block,a->>'chunk_count' n,
 a->>'sequence' seq,a->>'data' data FROM local;
CREATE TEMP VIEW submission AS SELECT *,a->'plan' plan,a->'manifest' manifest,
 a->>'worker_id' target,coalesce(a->>'idempotency_key',a->>'request_id',rid) token,
 digest(canon(json_remove(a,'$.idempotency_key'))) binding,
 a->'execution_bundle_reference' ref FROM local;
CREATE TEMP VIEW eligible AS SELECT f.id FROM fleet f,submission s
 WHERE (s.target IS NULL OR s.target=f.id) AND step6(3,
 EXISTS(SELECT 1 FROM jobs j WHERE j.worker=f.id AND j.phase<=5),
 NOT EXISTS(SELECT 1 FROM json_each(s.plan,'$.required_capabilities') c
 WHERE c.value NOT IN (SELECT value FROM json_each(f.row,'$.capabilities'))),f.fresh,0,1)=1
 ORDER BY f.id;
CREATE TEMP VIEW response AS SELECT json_object('schema_version','mncs-fabric.service-response.v0.1',
 'controller_id',controller,'request_id',rid,'served_at',stamp,
 'disposition',CASE WHEN err IS NULL THEN 'PASS' ELSE 'FAIL' END,
 'payload',json(coalesce(answer.payload,'{}')),'error',json(CASE WHEN err IS NOT NULL THEN json_object('message',err) END)) value
 FROM local,clock,answer;
CREATE TEMP TRIGGER local_request AFTER INSERT ON input WHEN NEW.kind IN (1,2) BEGIN
 DELETE FROM local; DELETE FROM answer;
 INSERT INTO local SELECT * FROM routing;
 INSERT INTO answer SELECT NULL,'Invalid request or unsupported operation' FROM local WHERE route=0;
 DELETE FROM replay WHERE expires<unixepoch('subsec');
 INSERT INTO replay SELECT rid,unixepoch(b->>'expires_at','subsec') FROM local WHERE route>0;
 UPDATE jobs SET phase=CASE WHEN phase=5 THEN 7 ELSE 8 END,command=NULL,
 reason=CASE WHEN phase=5 THEN 'UNKNOWN: execution deadline elapsed' ELSE 'expired in queue' END
 WHERE phase<=5 AND expires<unixepoch();
 INSERT INTO answer SELECT body,NULL FROM summary,local WHERE route IN (1,2,14);
 INSERT INTO answer SELECT row,NULL FROM fleet,local WHERE route=3 AND id=a->>'worker_id';
 INSERT INTO answer SELECT json_object('outcome',CASE WHEN min(fresh) THEN 'PASS' ELSE 'UNKNOWN' END,
 'workers',json_group_array(json_set(row,'$.refresh',CASE WHEN fresh THEN 'PASS' ELSE 'UNKNOWN' END))) ,NULL
 FROM fleet,local WHERE route=4 AND (a->>'worker_id' IS NULL OR id=a->>'worker_id')
 AND (a->>'worker_ids' IS NULL OR id IN (SELECT value FROM json_each(a,'$.worker_ids')))
 HAVING count(*)>0 AND count(*)=coalesce(json_array_length(a,'$.worker_ids'),count(*));
 UPDATE jobs SET phase=CASE phase WHEN 5 THEN 7 ELSE 8 END,command=NULL,
 reason=CASE phase WHEN 5 THEN 'UNKNOWN: grant revoked during dispatch' ELSE 'grant revoked' END
 WHERE phase<=5 AND worker=(SELECT a->>'worker_id' FROM local WHERE route=15);
 UPDATE nodes SET mode=CASE (SELECT route FROM local) WHEN 16 THEN 'DRAINED' WHEN 17 THEN 'ACTIVE' ELSE 'QUARANTINED' END
 WHERE NOT revoked AND id=(SELECT a->>'worker_id' FROM local WHERE route BETWEEN 16 AND 18 AND length(trim(a->>'reason')) BETWEEN 1 AND 1024);
 INSERT INTO answer SELECT row,NULL FROM fleet,local WHERE route BETWEEN 16 AND 18 AND id=a->>'worker_id' AND changes()=1;
 UPDATE nodes SET revoked=1,seen=0,sid=NULL,link=0 WHERE id=(SELECT a->>'worker_id' FROM local WHERE route=15);
 INSERT INTO answer SELECT row,NULL FROM fleet,local WHERE route=15 AND id=a->>'worker_id';
 -- Drop only expired payloads, retaining job bindings and result history.
 UPDATE jobs SET upload=NULL WHERE phase>=6 AND upload IN
 (SELECT id FROM uploads WHERE created<unixepoch()-3600) AND (SELECT route FROM local)=5;
 DELETE FROM uploads WHERE created<unixepoch()-3600 AND NOT EXISTS
 (SELECT 1 FROM jobs WHERE upload=uploads.id) AND (SELECT route FROM local)=5;
 INSERT OR IGNORE INTO uploads(id,bundle,archive,total,block,n,created)
 SELECT uid,bid,aid,total,block,n,unixepoch() FROM upload_req
 WHERE route=5 AND length(uid) BETWEEN 1 AND 128 AND length(bid)=64 AND bid NOT GLOB '*[^a-f0-9]*'
 AND length(aid)=71 AND substr(aid,1,7)='sha256:' AND total BETWEEN 1 AND 67108864
 AND block BETWEEN 1 AND 32768 AND n=(total+block-1)/block AND n BETWEEN 1 AND 2048
 AND (SELECT coalesce(sum(total),0) FROM uploads)+total<=268435456;
 INSERT INTO answer SELECT json_object('status',CASE WHEN u.done THEN 'ALREADY_PRESENT' ELSE 'TRANSFER_REQUIRED' END,
 'next_sequence',u.pos,'received_bytes',u.bytes),NULL FROM uploads u,upload_req r
 WHERE r.route=5 AND r.uid=u.id AND r.bid=u.bundle AND r.aid=u.archive AND r.total=u.total AND r.n=u.n AND r.block=u.block;
 INSERT INTO parts SELECT uid,r.seq,r.data FROM uploads u,upload_req r
 WHERE r.route=6 AND u.id=r.uid AND r.bid=u.bundle AND r.aid=u.archive AND NOT done AND u.pos=r.seq
 AND length(debase(r.data))=min(u.block,u.total-u.bytes);
 UPDATE uploads SET pos=pos+1,bytes=min(total,bytes+block)
 WHERE id=(SELECT uid FROM upload_req WHERE route=6) AND changes()=1;
 INSERT INTO answer SELECT json_object('status','ACCEPTED'),NULL FROM local WHERE route=6 AND changes()=1;
 UPDATE uploads SET done=1 WHERE pos=n AND bytes=total AND id IN
 (SELECT uid FROM upload_req r WHERE route=7 AND r.bid=uploads.bundle AND r.aid=uploads.archive
 AND r.total=uploads.total AND r.block=uploads.block AND r.n=uploads.n)
 AND archive=digest((SELECT group_concat(debase(data),'' ORDER BY seq) FROM parts WHERE upload=id));
 INSERT INTO answer SELECT json_object('status','COMMITTED'),NULL FROM local WHERE route=7 AND changes()=1;
 INSERT INTO jobs(id,origin,dedup,binding,worker,args,upload,phase,created,expires)
 SELECT digest(canon(json_array(client,token))),client,token,binding,(SELECT id FROM eligible LIMIT 1),a,u.id,CASE WHEN u.id IS NULL THEN 4 ELSE 1 END,
 unixepoch(),unixepoch()+120+(plan->>'timeout_seconds') FROM submission s LEFT JOIN uploads u ON
 u.id=(SELECT id FROM uploads WHERE done AND bundle=s.ref->>'bundle_identity' AND archive=s.ref->>'archive_identity' ORDER BY created DESC LIMIT 1)
 WHERE route IN (8,9) AND (a->>'execution_bundle_reference' IS NULL OR u.id IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM archive h WHERE h.origin=s.client AND h.token=s.token)
 AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.origin=client AND j.dedup=token)
 AND (SELECT id FROM eligible LIMIT 1) IS NOT NULL AND coalesce(a->>'replicas',1)=1
 AND plan->>'job_identity'=digest(canon(json_remove(plan,'$.job_identity')))
 AND manifest->>'manifest_identity'=digest(canon(json_remove(manifest,'$.manifest_identity')))
 AND plan->>'artifact_manifest_identity'=manifest->>'manifest_identity'
 AND plan->>'timeout_seconds' BETWEEN 1 AND 86400 AND json_type(plan,'$.required_capabilities')='array'
 AND a->>'placement' IS NULL AND a->>'runtime_observation' IS NULL AND a->>'runtime_capability_observation' IS NULL
 AND a->>'challenge' IS NULL AND a->>'consumer_context' IS NULL LIMIT 1;
 INSERT INTO answer SELECT j.public,NULL FROM work j,submission s
 WHERE route=8 AND j.origin=s.client AND j.dedup=s.token AND j.binding=s.binding;
 INSERT INTO output SELECT json_object('rid',s.rid,'job',j.id),1 FROM jobs j,submission s
 WHERE route=9 AND j.origin=s.client AND j.dedup=s.token AND j.binding=s.binding;
 INSERT INTO answer SELECT public,NULL FROM archive,local WHERE route IN (10,11) AND id=a->>'work_id';
 INSERT INTO answer SELECT j.public,NULL FROM work j,local WHERE route IN (10,11) AND j.id=a->>'work_id';
 INSERT INTO answer SELECT json_object('work',json_group_array(json(public))),NULL FROM
 (SELECT json_remove(public,'$.result') public FROM (
 SELECT public,created FROM work UNION ALL SELECT public,unixepoch(public->>'submitted_at') FROM archive
 ) ORDER BY created DESC LIMIT (SELECT min(1000,max(1,coalesce(a->>'limit',100))) FROM local))
 HAVING (SELECT route FROM local)=12;
 INSERT INTO answer SELECT NULL,'No eligible target, invalid binding or missing work' WHERE NOT EXISTS(SELECT 1 FROM answer) AND NOT EXISTS(SELECT 1 FROM output);
 INSERT INTO output SELECT json_set(value,'$.response_id',digest(canon(value))),0 FROM response;
END;
CREATE TEMP TRIGGER synchronous AFTER INSERT ON input WHEN NEW.kind=9 BEGIN
 DELETE FROM answer; DELETE FROM local;
 INSERT INTO local(rid) VALUES(NEW.b->>'rid');
 INSERT INTO answer SELECT result,reason FROM jobs WHERE id=NEW.b->>'job' AND phase>=6;
 INSERT INTO output SELECT json_set(value,'$.response_id',digest(canon(value))),0 FROM response;
 INSERT INTO output SELECT NEW.b,1 WHERE NOT EXISTS(SELECT 1 FROM answer);
END;

-- The transport maps a pinned certificate to peer before creating an event.
-- SQL views project canonical wire fields. The MNCS reducer controls admission,
-- transfer ordering, the write-ahead execution boundary and recovery.
CREATE TEMP VIEW envelope AS SELECT json_object(
 'protocol_version','mncs-fabric.protocol.v0.1','controller_id',controller,'worker_id',peer,
 'message_type',send.type,'job_id',job,'nonce',lower(hex(randomblob(24))),
 'request_id',send.rid,'payload',json(send.payload),'created_at',stamp,'expires_at',expiry) value
 FROM send,input,clock;
CREATE TEMP VIEW signed AS WITH stable AS MATERIALIZED (SELECT value FROM envelope) SELECT json_set(value,'$.message_id',digest(canon(value))) body FROM stable;
CREATE TEMP VIEW valid_wire AS SELECT req.* FROM req,nodes,clock
 WHERE nodes.id=req.peer AND nodes.enabled AND NOT nodes.revoked
 AND b->>'worker_id'=peer AND b->>'controller_id'=controller
 AND b->>'protocol_version'='mncs-fabric.protocol.v0.1'
 AND (SELECT count(*) FROM json_each(b))=11
 AND json_type(b,'$.authentication') IS NULL AND json_type(b,'$.payload')='object'
 AND length(rid) BETWEEN 1 AND 256 AND length(b->>'nonce') BETWEEN 16 AND 256
 AND unixepoch(b->>'expires_at')-unixepoch(b->>'created_at') BETWEEN 1 AND 86400 AND unixepoch(b->>'expires_at')>=unixepoch()-5 AND unixepoch(b->>'created_at')<=unixepoch()+30
 AND b->>'message_id'=digest(canon(json_remove(b,'$.message_id')));
CREATE TEMP VIEW observation AS SELECT r.description AS doc FROM req r
 WHERE r.description->>'worker_identity'=r.peer AND r.description->>'$.node.machine_label'=r.peer
 AND r.description->>'$.resource_snapshot.worker_identity'=r.peer
 AND r.description->>'description_identity'=digest(canon(json_remove(r.description,'$.description_identity')))
 AND r.description->>'$.node.record_id'=digest(canon(json_remove(r.description->'node','$.record_id')));
CREATE TEMP VIEW transfer AS SELECT j.*,u.bundle,u.archive,coalesce(u.n,0) n,u.total,u.block,
 'transfer-'||substr(j.id,8,32) tid,
 json_object('transfer_schema','mncs-fabric.bundle-transfer.v0.1','transfer_id','transfer-'||substr(j.id,8,32),
 'bundle_identity',u.bundle,'archive_identity',u.archive,'total_bytes',u.total,
 'chunk_bytes',u.block,'chunk_count',u.n) base,
 json_patch(json_object('job_plan',json(j.args->'plan'),'artifact_manifest',json(j.args->'manifest')),
 CASE WHEN j.upload IS NULL THEN '{}' ELSE json_object('execution_bundle',json(j.args->'execution_bundle_reference')) END) scope
 FROM jobs j LEFT JOIN uploads u ON u.id=j.upload JOIN input i ON j.worker=i.peer
 WHERE j.phase BETWEEN 1 AND 5;
CREATE TEMP VIEW returned AS SELECT t.id,t.phase,t.seq,t.n,r.payload p,r.rid,
 CASE WHEN r.type='bundle.response' AND r.payload->>'transfer_id'=t.tid THEN
 CASE r.payload->>'status' WHEN 'TRANSFER_REQUIRED' THEN 1 WHEN 'ALREADY_PRESENT' THEN 2
 WHEN 'ACCEPTED' THEN 3 WHEN 'COMMITTED' THEN 4 ELSE 0 END
 WHEN r.type='execution.result' AND t.phase=5
 AND r.b->>'job_id'=t.args->>'$.plan.job_id' AND r.payload->>'$.record.job_identity'=t.args->>'$.plan.job_identity'
 AND r.payload->>'$.record.artifact_manifest_identity'=t.args->>'$.manifest.manifest_identity'
 AND r.payload->>'$.record.record_id'=digest(canon(json_remove(r.payload->'record','$.record_id')))
 AND r.payload->>'result_identity'=r.payload->>'$.record.record_id'
 AND r.payload->>'$.receipt.extensions."mncs-fabric:node-label"'=r.peer
 AND r.payload->>'$.execution_bundle.bundle_identity' IS t.bundle
 AND r.payload->>'$.execution_bundle.archive_identity' IS t.archive THEN 5 ELSE 0 END AS code
 FROM transfer t,req r WHERE t.command=r.rid;
CREATE TEMP TABLE progress AS SELECT *,step6(4,phase,code,1,seq+1,n) next_phase FROM returned LIMIT 0;
CREATE TEMP TRIGGER traffic AFTER INSERT ON input WHEN NEW.kind BETWEEN 3 AND 8 BEGIN
 DELETE FROM send; DELETE FROM msg; DELETE FROM progress;
 SELECT CASE WHEN NEW.kind IN (3,4,7) AND NOT EXISTS(SELECT 1 FROM valid_wire)
 THEN RAISE(ABORT,'invalid authenticated envelope') END;
 DELETE FROM replay WHERE expires<unixepoch('subsec');
 INSERT INTO replay SELECT 'wire:'||NEW.peer||':'||(NEW.b->>'nonce'),unixepoch(NEW.b->>'expires_at')+6 WHERE NEW.kind IN (3,4,7);
 SELECT CASE WHEN NEW.kind=4 AND NOT EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND link=NEW.link)
 THEN RAISE(ABORT,'inactive session generation') END;
 SELECT CASE WHEN NEW.kind=3 AND (NEW.b->>'message_type' IS NOT 'worker.session.open' OR
 NOT EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND step6(2,link,enabled,NOT revoked,0,0)=1
 AND probing IS NULL AND NOT EXISTS(SELECT 1 FROM transfer WHERE command IS NOT NULL)))
 THEN RAISE(ABORT,'duplicate or unauthorized session') END;
 SELECT CASE WHEN NEW.kind IN (3,4,7) AND NEW.b->>'message_type' IN
 ('worker.session.open','worker.heartbeat','worker.describe.result') AND NOT EXISTS(SELECT 1 FROM observation)
 THEN RAISE(ABORT,'invalid description binding') END;
 UPDATE nodes SET generation=generation+1,sid='session-'||lower(hex(randomblob(18))),link=NEW.link
 WHERE NEW.kind=3 AND id=NEW.peer;
 SELECT CASE WHEN NEW.kind=7 AND NEW.b->>'message_type'='worker.describe.result'
 AND NOT EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND probing=NEW.b->>'request_id')
 THEN RAISE(ABORT,'unsolicited description') END;
 UPDATE nodes SET seen=unixepoch(),description=(SELECT doc FROM observation),probing=NULL
 WHERE id=NEW.peer AND ((NEW.kind=3) OR (NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat')
 OR (NEW.kind=7 AND NEW.b->>'message_type'='worker.describe.result' AND probing=NEW.b->>'request_id'));
 INSERT INTO send SELECT 'worker.session.accept',NEW.b->>'request_id','worker-session',
 json_object('session_id',sid,'generation',generation,'heartbeat_seconds',2,
 'controller_contract_identity',digest('mncs.fabric.service.v1')) FROM nodes WHERE id=NEW.peer AND NEW.kind=3;
 INSERT INTO output SELECT body,0 FROM signed WHERE NEW.kind=3;
 DELETE FROM send;

 -- Replies are consumed once and only for the reserved request.
 SELECT CASE WHEN NEW.kind=7 AND NEW.b->>'message_type'='worker.heartbeat' THEN RAISE(ABORT,'unexpected direct heartbeat') END;
 SELECT CASE WHEN NEW.kind=7 AND NEW.b->>'message_type'='worker.describe.result'
 AND NOT EXISTS(SELECT 1 FROM observation) THEN RAISE(ABORT,'invalid direct description') END;
 INSERT INTO progress SELECT *,step6(4,phase,code,1,seq+1,n) FROM returned WHERE NEW.kind IN (4,7);
 SELECT CASE WHEN NEW.kind IN (4,7) AND NEW.b->>'message_type' NOT IN ('worker.heartbeat','worker.describe.result')
 AND NOT EXISTS(SELECT 1 FROM progress) THEN RAISE(ABORT,'unsolicited response') END;
 UPDATE jobs SET phase=p.next_phase,seq=jobs.seq+(p.code=3),command=NULL,
 reason=CASE WHEN p.next_phase=8 THEN coalesce(p.p->>'diagnostic','invalid result or rejected command') END,
 result=CASE WHEN p.next_phase=6 THEN json_object('results',json_array(json_object(
 'schema_version','mncs-fabric.consumer-result.v0.1','disposition','EXECUTED',
 'worker_identity',NEW.peer,'request_identity',p.rid,'record',json(p.p->'record'),
 'receipt',json(p.p->'receipt'),'job_identity',p.p->>'$.record.job_identity',
 'record_identity',p.p->>'result_identity','receipt_identity',p.p->>'$.receipt.receipt_identity',
 'bundle_identity',p.p->>'$.execution_bundle.bundle_identity'))) END
 FROM progress p WHERE jobs.id=p.id;
 UPDATE jobs SET phase=CASE WHEN phase=4 AND upload IS NULL AND expires>=unixepoch() THEN 4 ELSE step6(6,phase,0,1,max(0,unixepoch()-created),expires-created) END,seq=0,command=NULL,
 reason=CASE WHEN phase=5 THEN 'UNKNOWN: connection lost after dispatch' END
 WHERE worker=NEW.peer AND phase<=5 AND ((NEW.kind=5 AND EXISTS(
 SELECT 1 FROM nodes WHERE id=NEW.peer AND link=NEW.link)) OR NEW.kind=8);
 UPDATE nodes SET link=0,seen=0,sid=NULL,probing=NULL,probe_at=0 WHERE id=NEW.peer
 AND ((NEW.kind=5 AND link=NEW.link) OR (NEW.kind=8 AND link=0));

 -- Polls use one outstanding command per worker. A direct command uses
 -- exactly the same reservation and result projection as a reverse session.
 UPDATE nodes SET probing='describe-'||lower(hex(randomblob(20))),probe_at=unixepoch()
 WHERE NEW.kind=6 AND id=NEW.peer AND direct AND enabled AND NOT revoked AND link=0
 AND unixepoch()-probe_at>120 AND NOT EXISTS(SELECT 1 FROM transfer);
 INSERT INTO send SELECT 'worker.describe.request',probing,'worker-description',
 json_object('description_request_identity',digest(probing)) FROM nodes
 WHERE NEW.kind=6 AND id=NEW.peer AND link=0 AND probing IS NOT NULL AND NOT revoked;
 INSERT INTO send SELECT CASE phase WHEN 1 THEN 'bundle.offer' WHEN 2 THEN 'bundle.chunk'
 WHEN 3 THEN 'bundle.commit' WHEN 4 THEN 'dispatch.request' END,
 CASE WHEN phase=4 THEN id ELSE tid||':'||phase||':'||seq END,
 CASE WHEN phase=4 THEN args->>'$.plan.job_id' ELSE 'bundle:'||tid END,
 CASE phase WHEN 2 THEN json_set(base,'$.sequence',seq,'$.data',
 (SELECT data FROM parts WHERE parts.upload=t.upload AND parts.seq=t.seq))
 WHEN 4 THEN json_set(scope,'$.request_identity',digest(canon(scope))) ELSE base END
 FROM transfer t WHERE phase<5 AND command IS NULL AND expires>=unixepoch()
 AND NOT EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND mode='QUARANTINED')
 AND NOT EXISTS(SELECT 1 FROM send)
 AND ((NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat') OR
 (NEW.kind=6 AND EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND link=0 AND direct AND NOT revoked AND enabled)));
 UPDATE jobs SET command=(SELECT rid FROM send),phase=step6(5,phase,0,1,unixepoch()-created,expires-created)
 WHERE id IN (SELECT id FROM transfer WHERE command IS NULL AND phase<5)
 AND EXISTS(SELECT 1 FROM send WHERE type<>'worker.describe.request');
 INSERT INTO msg SELECT body FROM signed;
 INSERT INTO output SELECT body,0 FROM msg WHERE NEW.kind=6;
 INSERT INTO output SELECT '{}',0 WHERE NEW.kind=7;
 DELETE FROM send;
 INSERT INTO send SELECT 'worker.heartbeat.ack','ack-'||sid,'worker-session',
 json_object('session_id',sid,'generation',generation,'command',json((SELECT body FROM msg)))
 FROM nodes WHERE NEW.kind=4 AND id=NEW.peer AND link=NEW.link;
 INSERT INTO output SELECT body,0 FROM signed WHERE NEW.kind=4;
END;
