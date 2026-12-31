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
CREATE TABLE IF NOT EXISTS release_claims(worker TEXT PRIMARY KEY,member TEXT,claim TEXT,release_id TEXT,archive TEXT);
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
 -- Public client protocol compatibility, independent of the worker build.
 'fabric_version','0.2.0a31','max_output_bytes',131072,
 'service_features',json_object('persistent_fleet_read',json('true'),
 'last_known_fleet_status',json('true'),'persistent_fleet_refresh',json('true'),
 'persistent_service_execution',json('true'),'worker_rendezvous',json('true')),
 'service_capabilities',json_object('operations',json_object(
 'fleet.list',json('true'),'fleet.status',json('true'),'fleet.refresh',json('true'),
 'execution.dispatch',json('true'))),
 'worker_count',(SELECT count(*) FROM fleet),'service','native-mncs','fleet_authority','persistent-controller') body FROM clock;
CREATE TABLE IF NOT EXISTS replicas(child TEXT PRIMARY KEY REFERENCES jobs(id), parent TEXT NOT NULL, ordinal INTEGER NOT NULL, UNIQUE(parent,ordinal));
CREATE TEMP TABLE chosen(worker TEXT PRIMARY KEY, ordinal INTEGER);
CREATE TEMP VIEW grouped AS SELECT coalesce(r.parent,j.id) id,j.created,
 CASE WHEN min(j.phase)<6 THEN min(j.phase) ELSE max(j.phase) END phase,
 max(j.reason) reason, CASE WHEN min(j.phase)=6 AND max(j.phase)=6 THEN
 json_object('results',json_group_array(json(j.result->'$.results[0]') ORDER BY r.ordinal)) END result
 FROM jobs j LEFT JOIN replicas r ON j.id=r.child GROUP BY coalesce(r.parent,j.id);
CREATE TEMP VIEW work AS SELECT *, json_object('work_id',id,'worker_id',worker,
 'job_id',args->>'$.plan.job_id','result_available',json(CASE WHEN result IS NULL THEN 'false' ELSE 'true' END),
 'persistent',json('true'),'attempt',1,'submitted_at',strftime('%Y-%m-%dT%H:%M:%SZ',created,'unixepoch'),
 'state',CASE phase WHEN 6 THEN 'COMPLETED' WHEN 7 THEN 'FAILED' WHEN 8 THEN 'FAILED'
 WHEN 1 THEN 'QUEUED' WHEN 4 THEN 'QUEUED' ELSE 'RUNNING' END,'reason',reason,'result',json(result)) public FROM (SELECT g.*,j.origin,j.dedup,j.binding,j.worker,j.args FROM grouped g JOIN jobs j ON j.id=g.id);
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
 UPDATE nodes SET enabled=1 WHERE id IN (SELECT worker FROM joins WHERE decision->>'decision'='APPROVED');
 INSERT INTO desired SELECT value->>'name',value->'rollout' FROM json_each(NEW.b,'$.workers') WHERE json_type(value,'$.rollout')='object';
 UPDATE stages SET phase='FAIL',command=NULL WHERE command IS NOT NULL AND phase='APPLY';
 UPDATE stages SET command=NULL WHERE command IS NOT NULL;
 INSERT INTO scheduler(singleton,policy) VALUES(1,coalesce(NEW.b->>'availability_policy','{"schema_version":"mncs-fabric.availability-policy.v0.1","timezone":"UTC","paused":false,"workers":{},"source":"none"}')) ON CONFLICT(singleton) DO UPDATE SET policy=excluded.policy;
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
 WHEN 'worker.drain' THEN 16 WHEN 'worker.resume' THEN 17 WHEN 'worker.quarantine' THEN 18 WHEN 'worker.revoke' THEN 15
 WHEN 'schedule.enqueue' THEN 19
 WHEN 'schedule.list' THEN 20
 WHEN 'schedule.tick' THEN 21
 WHEN 'schedule.pause' THEN 22
 WHEN 'schedule.resume' THEN 23
 WHEN 'schedule.policy' THEN 24
 WHEN 'enrollment.create' THEN 25
 WHEN 'enrollment.list' THEN 26
 WHEN 'enrollment.submit' THEN 27
 WHEN 'enrollment.pending' THEN 28
 WHEN 'enrollment.inspect' THEN 29
 WHEN 'enrollment.approve' THEN 30
 WHEN 'enrollment.deny' THEN 31
 WHEN 'enrollment.expire' THEN 32
 WHEN 'fleet.rollout' THEN 33
 WHEN 'worker.leaf.publish' THEN 34 WHEN 'worker.leaf.status' THEN 35
 WHEN 'worker.generation.authorize' THEN 36 WHEN 'worker.generation.status' THEN 37
 WHEN 'worker.release.begin' THEN 38 WHEN 'worker.release.chunk' THEN 39
 WHEN 'worker.release.approve' THEN 40
 WHEN 'worker.release.claim' THEN 41 WHEN 'worker.release.finish' THEN 42
 ELSE 0 END,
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
 a->>'placement' placement,coalesce(a->>'replicas',1) copies,a->'execution_bundle_reference' ref FROM local;
CREATE TEMP VIEW eligible AS SELECT f.id FROM fleet f JOIN nodes nd ON nd.id=f.id,submission s
 WHERE (s.target IS NULL OR s.target=f.id) AND step6(3,
 (EXISTS(SELECT 1 FROM jobs j WHERE j.worker=f.id AND j.phase<=5) OR EXISTS(SELECT 1 FROM head WHERE worker=f.id)),
 NOT EXISTS(SELECT 1 FROM json_each(s.plan,'$.required_capabilities') c
 WHERE c.value NOT IN (SELECT value FROM json_each(f.row,'$.capabilities'))),f.fresh,0,1)=1
 AND (s.placement IS NULL OR (
 s.placement->>'schema_version'='mncs-fabric.execution-placement-request.v0.1'
 AND s.placement->>'resource_max_age_seconds' BETWEEN 0 AND 86400
 AND s.placement->>'placement_request_identity'=digest(canon(json_remove(s.placement,'$.placement_request_identity')))
 AND NOT EXISTS(SELECT 1 FROM json_each(s.placement,'$.required_capabilities') c WHERE c.value NOT IN (SELECT value FROM json_each(f.row,'$.capabilities')))
 AND unixepoch()-unixepoch(nd.description->>'$.resource_snapshot.captured_at') BETWEEN -30 AND s.placement->>'resource_max_age_seconds'
 AND coalesce(nd.description->>'$.resource_snapshot.host_memory_available_bytes',0)>=coalesce(s.placement->>'minimum_host_memory_bytes',0)
 AND ((s.placement->>'execution_device'<>'accelerator' AND s.placement->>'offload'<>'sequential-cpu') OR EXISTS(SELECT 1 FROM json_each(nd.description,'$.resource_snapshot.accelerators') acc
 WHERE s.placement->>'accelerator_backend' IS NULL OR acc.value->>'backend'=s.placement->>'accelerator_backend'))))
 AND (s.a->>'$.runtime_observation.worker_identity' IS NULL OR s.a->>'$.runtime_observation.worker_identity'=f.id)
 AND (s.a->>'$.runtime_capability_observation.worker_identity' IS NULL OR s.a->>'$.runtime_capability_observation.worker_identity'=f.id)
 ORDER BY f.id;
CREATE TEMP VIEW response AS SELECT json_object('schema_version','mncs-fabric.service-response.v0.1',
 'controller_id',controller,'request_id',rid,'served_at',stamp,
 'disposition',CASE WHEN err IS NULL THEN 'PASS' ELSE 'FAIL' END,
 'payload',json(coalesce(answer.payload,'{}')),'error',json(CASE WHEN err IS NOT NULL THEN json_object('message',err) END)) value
 FROM local,clock,answer;
-- Enrollment grants are one-use. Token plaintext stays in temporary memory.
CREATE TABLE IF NOT EXISTS grants(id TEXT PRIMARY KEY, doc TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS joins(id TEXT PRIMARY KEY, grant_id TEXT UNIQUE REFERENCES grants(id),
 worker TEXT NOT NULL, pem TEXT NOT NULL, doc TEXT NOT NULL, decision TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS one_approved_key ON joins(pem) WHERE decision->>'decision'='APPROVED';
CREATE TEMP TABLE issue(secret TEXT,doc TEXT);
CREATE TEMP VIEW permits AS SELECT g.id, json_set(json_remove(g.doc,'$.event','$.token_digest'),
 '$.authorization_id',g.id,'$.status',CASE WHEN g.expires<=unixepoch('subsec') THEN 'EXPIRED' WHEN j.id IS NOT NULL THEN 'CONSUMED' ELSE 'ACTIVE' END) item FROM grants g LEFT JOIN joins j ON j.grant_id=g.id;
CREATE TEMP VIEW requests AS SELECT j.*,g.expires,json_set(j.doc,'$.status',
 coalesce(j.decision->>'decision',CASE WHEN g.expires<=unixepoch('subsec') THEN 'EXPIRED' ELSE 'PENDING' END)) item
 FROM joins j JOIN grants g ON g.id=j.grant_id;
CREATE TEMP TRIGGER authorize_key AFTER INSERT ON input WHEN NEW.kind=10 BEGIN
 INSERT INTO output SELECT json_object('name',worker),0 FROM joins JOIN nodes ON nodes.id=worker
 WHERE decision->>'decision'='APPROVED' AND enabled AND NOT revoked AND pem=json_extract(NEW.b,'$');
END;
CREATE TEMP VIEW incoming AS SELECT a->'request' doc,a->>'token' secret,a->>'$.request.worker_identity' worker,
 a->>'$.request.public_key_pem' pem FROM local WHERE route=27;
CREATE TEMP VIEW choices AS SELECT j.id, json_object('schema_version','mncs-fabric.enrollment-decision.v0.1',
 'request_id',j.id,'worker_id',j.worker,'decision',CASE route WHEN 30 THEN 'APPROVED' WHEN 31 THEN 'DENIED' ELSE 'EXPIRED' END,
 'public_key_identity',digest(j.pem),'decided_at',stamp,'reason',CASE route WHEN 31 THEN coalesce(a->>'reason','operator denied enrollment')
 WHEN 32 THEN 'enrollment authorization expired' END,'event','decision') doc
 FROM requests j,local,clock WHERE route BETWEEN 30 AND 32 AND j.id=a->>'request_id' AND j.decision IS NULL
 AND (route<>30 OR coalesce(a->>'worker_id',j.worker)=j.worker)
 AND ((route=32 AND expires<=unixepoch('subsec')) OR (route<>32 AND expires>unixepoch('subsec')));
CREATE TABLE IF NOT EXISTS queue(id TEXT PRIMARY KEY,doc TEXT NOT NULL,assigned TEXT,at INTEGER);
CREATE TABLE IF NOT EXISTS scheduler(singleton INTEGER PRIMARY KEY CHECK(singleton=1),paused INTEGER DEFAULT 0,policy TEXT);
CREATE TEMP TABLE picks(id TEXT PRIMARY KEY,worker TEXT);
CREATE TEMP VIEW tick AS SELECT coalesce(a->>'policy',policy) rules,coalesce(a->>'now',stamp) moment
 FROM local,scheduler,clock WHERE route=21 AND NOT paused;
CREATE TEMP VIEW windows AS SELECT spec.key worker,spec.value spec,w.value win,
 local_minute(coalesce(rules->>'timezone','UTC'),unixepoch(moment)) minute
 FROM tick,json_each(rules,'$.workers') spec,json_each(spec.value,'$.windows') w
 WHERE rules->>'schema_version'='mncs-fabric.availability-policy.v0.1'
 AND NOT coalesce(rules->>'paused',0) AND NOT coalesce(spec.value->>'paused',0);
CREATE TEMP VIEW candidates AS SELECT q.id,f.id worker FROM queue q JOIN windows w JOIN fleet f ON f.id=w.worker
 WHERE q.assigned IS NULL AND f.fresh AND coalesce(q.doc->>'required_worker_id',f.id)=f.id
 AND NOT EXISTS(SELECT 1 FROM jobs WHERE worker=f.id AND phase<=5) AND NOT EXISTS(SELECT 1 FROM head WHERE worker=f.id)
 AND NOT EXISTS(SELECT 1 FROM json_each(q.doc,'$.required_capabilities') cap WHERE cap.value NOT IN (SELECT value FROM json_each(f.row,'$.capabilities')))
 AND (coalesce(json_array_length(spec,'$.allowed_workload_classes'),0)=0 OR q.doc->>'workload_class' IN (SELECT value FROM json_each(spec,'$.allowed_workload_classes')))
 AND substr('montuewedthufrisatsun',1+3*(minute/1440),3) IN (SELECT value FROM json_each(win,'$.days'))
 AND win->>'start' GLOB '[0-2][0-9]:[0-5][0-9]' AND win->>'start'<'24:00'
 AND win->>'end' GLOB '[0-2][0-9]:[0-5][0-9]' AND win->>'end'<'24:00'
 AND step6(11,CAST(strftime('%H',win->>'start') AS INTEGER)*60+CAST(strftime('%M',win->>'start') AS INTEGER),
 CAST(strftime('%H',win->>'end') AS INTEGER)*60+CAST(strftime('%M',win->>'end') AS INTEGER),1,minute%1440,0)=1;
-- Rollouts snapshot operator-provisioned actions. Socket callers cannot inject commands.
CREATE TABLE IF NOT EXISTS deployments(id INTEGER PRIMARY KEY,plan TEXT NOT NULL,active INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS single_rollout ON deployments(active) WHERE active=1;
CREATE TABLE IF NOT EXISTS stages(run INTEGER REFERENCES deployments(id),pos INTEGER,worker TEXT,config TEXT,
 phase TEXT,command TEXT,deadline INTEGER,generation INTEGER,cert TEXT,restart INTEGER DEFAULT 0,PRIMARY KEY(run,pos));
CREATE TEMP TABLE targets(pos INTEGER PRIMARY KEY,worker TEXT,config TEXT);
CREATE TEMP TABLE desired(worker TEXT PRIMARY KEY,config TEXT);
CREATE TEMP TABLE current_run(id INTEGER);
CREATE TEMP VIEW head AS SELECT s.*,d.plan FROM stages s JOIN deployments d ON s.run=d.id
 WHERE d.active AND s.phase NOT IN ('PASS','FAIL') ORDER BY s.pos LIMIT 1;
CREATE TEMP VIEW report AS SELECT id,json_set(plan,'$.rollout_identity',digest(canon(plan))) body FROM deployments;
CREATE TEMP TRIGGER advance AFTER UPDATE OF phase ON stages WHEN NEW.phase IN ('FAIL','PASS') AND NEW.phase<>OLD.phase BEGIN
 UPDATE deployments SET plan=json_insert(plan,'$.results[#]',json_object('worker_id',NEW.worker,
 'role',CASE WHEN NEW.pos<=plan->>'canary_count' THEN 'canary' ELSE 'remainder' END,
 'succeeded',json(CASE NEW.phase WHEN 'PASS' THEN 'true' ELSE 'false' END),
 'failed',json(CASE NEW.phase WHEN 'FAIL' THEN 'true' ELSE 'false' END),
 'management_state',CASE NEW.phase WHEN 'PASS' THEN 'READY' ELSE 'UNKNOWN' END,
 'certification_identity',NEW.cert,'phase',OLD.phase,'diagnostic',CASE WHEN NEW.phase='FAIL' THEN
 coalesce((SELECT substr(detail,1,128) FROM stage_log WHERE run=NEW.run AND pos=NEW.pos AND phase=OLD.phase ORDER BY rowid DESC LIMIT 1),'NO_VERIFIED_REPLY') ELSE (SELECT detail FROM stage_log WHERE run=NEW.run AND pos=NEW.pos AND detail='OPTIONAL_OLLAMA_OFFLINE' LIMIT 1) END,'restart_required',json(CASE NEW.restart WHEN 1 THEN 'true' ELSE 'false' END)))
 WHERE id=NEW.run;
 UPDATE deployments SET active=0,plan=json_set(plan,'$.state','STOPPED','$.canary_status',
 CASE WHEN NEW.pos<=plan->>'canary_count' THEN 'CANARY_FAILED' ELSE 'ROLLOUT_STOPPED' END)
 WHERE id=NEW.run AND step6(12,NEW.pos-1,NEW.phase='PASS',1,plan->>'stop_on_failure',plan->>'canary_count')=0;
 UPDATE deployments SET plan=json_set(plan,'$.canary_status','CANARY_SUCCEEDED')
 WHERE id=NEW.run AND active AND NEW.pos=plan->>'canary_count';
 UPDATE deployments SET active=0,plan=json_set(plan,'$.state',CASE WHEN EXISTS(SELECT 1 FROM stages WHERE run=NEW.run AND phase='FAIL') THEN 'FAILED' ELSE 'COMPLETED' END)
 WHERE id=NEW.run AND active AND NOT EXISTS(SELECT 1 FROM head);
END;
CREATE TABLE IF NOT EXISTS stage_log(run INTEGER,pos INTEGER,phase TEXT,at INTEGER,outcome TEXT,detail TEXT);
-- Older agents fail both discovery layers when only the CLI is installed.
-- Preserve the signed report and require independent READY verification.
CREATE TEMP VIEW optional_ollama AS
 WITH report AS (SELECT b->'$.payload.certification' cert FROM input),
 layers AS (SELECT value->>'name' name,value->>'status' status,value->>'applicable' applicable
            FROM report,json_each(cert,'$.layers'))
 SELECT 1 FROM report WHERE cert->>'schema_version'='mncs-fabric.certification-result.v0.1'
 AND cert->>'disposition'='FAILED' AND cert->>'failing_layer'='ollama'
 AND json_type(cert,'$.profiles')='array' AND json_type(cert,'$.layers')='array'
 AND step6(13,
   (SELECT count(*) FROM json_each(cert,'$.profiles') WHERE value IN ('mncs-inference-worker','mncs-mnel-worker')),
   (SELECT count(*) FROM layers WHERE name NOT IN ('ollama','model_discovery')
    AND NOT ((status IS 'PASS' AND applicable IS 1) OR (status IS 'SKIP' AND applicable IS 0))),
   (SELECT count(*)>=9 AND count(DISTINCT name)=count(*) AND
    sum(name IN ('connectivity','execution') AND status='PASS')=2 AND
    sum(name IN ('repository_access','github','forge','inference','harness'))=5 FROM layers),
   (SELECT count(*) FROM layers WHERE name IN ('ollama','model_discovery') AND status='FAIL' AND applicable=1),0)=1;
CREATE TABLE IF NOT EXISTS generation_offers(
 worker TEXT NOT NULL REFERENCES nodes(id), member TEXT NOT NULL,
 boot TEXT NOT NULL, target TEXT NOT NULL, signature TEXT NOT NULL,
 issued INTEGER NOT NULL, PRIMARY KEY(worker,boot)
);
-- A trial requires an explicit operator drain, not just an empty queue.
CREATE TEMP VIEW generation_ready AS SELECT n.id,n.member,
 n.description->>'$.os_generation.boot' boot,n.description->>'$.os_generation.target' target
 FROM nodes n WHERE n.enabled AND NOT n.revoked AND n.mode='DRAINED'
 AND n.link>0 AND n.seen>=unixepoch()-25 AND n.probing IS NULL
 AND n.description->>'$.os_generation.schema_version'='mncs-fabric.generation.v1'
 AND n.description->>'$.os_generation.membership_id'=n.member
 AND n.description->>'$.os_generation.trial'=0
 AND step6(15,EXISTS(SELECT 1 FROM jobs WHERE worker=n.id AND phase<=5),
 n.mode='DRAINED',n.description->>'$.os_generation.trial'=0,1,
 NOT EXISTS(SELECT 1 FROM head WHERE worker=n.id))=1;
CREATE TEMP VIEW idle_generation AS SELECT r.id,json_object(
 'schema_version','mncs-fabric.generation.v1','membership_id',r.member,
 'boot',r.boot,'target',r.target,'signature',o.signature) offer
 FROM generation_ready r JOIN generation_offers o
 ON o.worker=r.id AND o.member=r.member AND o.boot=r.boot AND o.target=r.target
 WHERE unixepoch()-o.issued BETWEEN 0 AND 300;
-- One content-addressed release in flight per enrolled machine.
CREATE TABLE IF NOT EXISTS release_stream(
 worker TEXT PRIMARY KEY REFERENCES nodes(id),member TEXT,boot TEXT,target TEXT,
 archive TEXT,total INTEGER,signature TEXT,pos INTEGER,issued INTEGER
);
CREATE TABLE IF NOT EXISTS release_data(
 worker TEXT,seq INTEGER,data TEXT,PRIMARY KEY(worker,seq)
) WITHOUT ROWID;
CREATE TEMP VIEW release_ready AS SELECT r.*,n.description->>'$.os_generation.next' cursor,
 n.description->>'$.os_generation.archive' current_archive
 FROM generation_ready r JOIN nodes n ON n.id=r.id
 WHERE n.description->>'$.os_generation.receiver'='mncs-fabric.release.v1'
 AND n.description->>'$.os_generation.stage'=40
 AND n.description->>'$.os_generation.handoff'=''
 AND length(r.target) BETWEEN 1 AND 64 AND length(r.boot)=36;
CREATE TEMP VIEW release_window AS SELECT s.*,CASE WHEN r.current_archive=s.archive THEN r.cursor ELSE 0 END start
 FROM release_stream s JOIN release_ready r ON s.worker=r.id AND s.member=r.member
 AND s.boot=r.boot AND s.target=r.target
 WHERE s.pos=(s.total+30719)/30720 AND unixepoch()-s.issued BETWEEN 0 AND 3600;
CREATE TEMP VIEW release_delivery AS SELECT worker,json_object(
 'schema_version','mncs-fabric.release.v1','membership_id',member,'boot',boot,'target',target,
 'archive',archive,'signature',signature,'total',total,'seq',start,
 'data',(SELECT group_concat(data,'' ORDER BY seq) FROM release_data d
 WHERE d.worker=w.worker AND seq>=w.start AND seq<w.start+8 AND seq<w.pos)) offer
 FROM release_window w WHERE start>=0 AND start<pos AND start%8=0;
CREATE TABLE IF NOT EXISTS promotion_offers(
 worker TEXT PRIMARY KEY REFERENCES nodes(id), member TEXT NOT NULL, boot TEXT NOT NULL,
 slot TEXT NOT NULL, archive TEXT NOT NULL, signature TEXT NOT NULL, issued INTEGER NOT NULL
);
-- Bind trial permission to the completed stream and the current connection.
CREATE TEMP VIEW promotable AS SELECT n.id,n.member,s.target slot,s.archive,
 n.description->>'$.os_generation.boot' boot
 FROM nodes n JOIN release_stream s ON s.worker=n.id AND s.member=n.member
 WHERE n.enabled AND NOT n.revoked AND n.mode='DRAINED' AND n.link>0
 AND n.seen>=unixepoch()-20 AND n.probing IS NULL AND s.pos=(s.total+30719)/30720
 AND s.boot<>n.description->>'$.os_generation.boot'
 AND n.description->>'$.os_generation.slot'=s.target
 AND n.description->>'$.os_generation.archive'=s.archive
 AND n.description->>'$.os_generation.membership_id'=n.member
 AND n.description->>'$.os_generation.promotion'='mncs-fabric.promotion.v1'
 AND n.description->>'$.os_generation.hdmi'='enabled'
 AND n.description->>'$.os_generation.stage'=40
 AND step6(17,EXISTS(SELECT 1 FROM jobs WHERE worker=n.id AND phase<=5),
 n.description->>'$.os_generation.trial',1,unixepoch()-s.issued,
 NOT EXISTS(SELECT 1 FROM head WHERE worker=n.id))=1;
CREATE TEMP VIEW promotion_delivery AS SELECT r.id,json_object(
 'schema_version','mncs-fabric.promotion.v1','membership_id',r.member,
 'boot',r.boot,'slot',r.slot,'archive',r.archive,'signature',p.signature) offer
 FROM promotable r JOIN promotion_offers p ON p.worker=r.id AND p.member=r.member
 AND p.boot=r.boot AND p.slot=r.slot AND p.archive=r.archive
 WHERE unixepoch()-p.issued BETWEEN 0 AND 90;
CREATE TABLE IF NOT EXISTS leaf_offers(
 worker TEXT PRIMARY KEY REFERENCES nodes(id), member TEXT NOT NULL,
 leaf TEXT NOT NULL, fingerprint TEXT NOT NULL, issued INTEGER NOT NULL
);
-- Negotiated only by workers with a local membership pin. Report the
-- fingerprint of the credential selected for the current TLS handshake.
CREATE TEMP VIEW idle_leaf AS SELECT n.id, json_object(
 'schema_version','mncs-fabric.leaf.v1','membership_id',n.member,'certificate',o.leaf) offer
 FROM nodes n JOIN leaf_offers o ON o.worker=n.id AND o.member=n.member
 WHERE n.enabled AND NOT n.revoked AND n.mode='ACTIVE' AND n.link>0
 AND n.description->>'$.leaf.membership_id'=n.member
 AND n.description->>'$.leaf.schema_version'='mncs-fabric.leaf.v1'
 AND step6(14,EXISTS(SELECT 1 FROM jobs WHERE worker=n.id AND phase<=5),
 n.description->>'$.leaf.fingerprint'<>o.fingerprint, n.probing IS NULL,
 length(CAST(o.leaf AS BLOB)),NOT EXISTS(SELECT 1 FROM head WHERE worker=n.id))=1;
CREATE TEMP TABLE ack AS SELECT run,pos,phase,config,command FROM stages LIMIT 0;

CREATE TEMP TRIGGER local_request AFTER INSERT ON input WHEN NEW.kind IN (1,2) BEGIN
 DELETE FROM local; DELETE FROM answer;
 INSERT INTO local SELECT * FROM routing;
 INSERT INTO answer SELECT NULL,'Invalid request or unsupported operation' FROM local WHERE route=0;
 DELETE FROM replay WHERE expires<unixepoch('subsec');
 INSERT INTO replay SELECT rid,unixepoch(b->>'expires_at','subsec') FROM local WHERE route>0;
 UPDATE jobs SET phase=CASE WHEN phase=5 THEN 7 ELSE 8 END,command=NULL,
 reason=CASE WHEN phase=5 THEN 'UNKNOWN: execution deadline elapsed' ELSE 'expired in queue' END
 WHERE phase<=5 AND expires<unixepoch();
 DELETE FROM issue;
 INSERT INTO promotion_offers
 SELECT r.id,r.member,r.boot,r.slot,r.archive,a->>'signature',unixepoch()
 FROM local JOIN promotable r ON r.id=a->>'worker_id'
 WHERE route=40 AND a->>'schema_version'='mncs-fabric.promotion.v1'
 AND (SELECT count(*) FROM json_each(a))=7 AND json_type(a,'$.signature')='text'
 AND length(CAST(a->>'signature' AS BLOB)) BETWEEN 1 AND 1024
 AND r.member=a->>'membership_id' AND r.boot=a->>'boot' AND r.slot=a->>'slot'
 AND r.archive=a->>'archive'
 ON CONFLICT(worker) DO UPDATE SET member=excluded.member,boot=excluded.boot,
 slot=excluded.slot,archive=excluded.archive,signature=excluded.signature,issued=excluded.issued
 WHERE promotion_offers.boot<>excluded.boot;
 INSERT INTO answer SELECT json_object('approval',digest(p.signature),'boot',p.boot),NULL
 FROM local JOIN promotion_offers p ON p.worker=a->>'worker_id' JOIN promotable r ON r.id=p.worker
 WHERE route=40 AND p.boot=a->>'boot' AND r.boot=p.boot AND p.archive=a->>'archive'
 AND p.member=a->>'membership_id' AND p.slot=a->>'slot' AND p.signature=a->>'signature'
 AND unixepoch()-p.issued BETWEEN 0 AND 90;
 INSERT INTO release_stream
 SELECT r.id,r.member,r.boot,r.target,a->>'archive',a->>'total',a->>'signature',0,unixepoch()
 FROM local JOIN release_ready r ON r.id=a->>'worker_id'
 WHERE route=38 AND a->>'schema_version'='mncs-fabric.release.v1'
 AND r.member=a->>'membership_id' AND r.boot=a->>'boot' AND r.target=a->>'target'
 AND json_type(a,'$.total')='integer' AND a->>'total' BETWEEN 1 AND 268435456
 AND json_type(a,'$.signature')='text' AND length(CAST(a->>'signature' AS BLOB)) BETWEEN 1 AND 1024
 AND length(a->>'archive')=71 AND substr(a->>'archive',1,7)='sha256:'
 AND substr(a->>'archive',8) NOT GLOB '*[^a-f0-9]*'
 ON CONFLICT(worker) DO UPDATE SET member=excluded.member,boot=excluded.boot,target=excluded.target,
 archive=excluded.archive,total=excluded.total,signature=excluded.signature,pos=CASE
 WHEN release_stream.member=excluded.member AND release_stream.target=excluded.target
 AND release_stream.archive=excluded.archive AND release_stream.total=excluded.total
 AND release_stream.signature=excluded.signature AND release_stream.pos=(excluded.total+30719)/30720
 THEN release_stream.pos ELSE 0 END,issued=excluded.issued
 WHERE release_stream.boot<>excluded.boot OR release_stream.member<>excluded.member;
 -- Reuse record storage progressively. A reset cursor exposes no old data.
 INSERT INTO answer SELECT json_object('next_sequence',s.pos),NULL FROM local JOIN release_stream s ON worker=a->>'worker_id'
 WHERE route=38 AND s.member=a->>'membership_id' AND s.boot=a->>'boot' AND s.target=a->>'target'
 AND s.archive=a->>'archive' AND s.signature=a->>'signature' AND s.total=a->>'total'
 AND unixepoch()-s.issued BETWEEN 0 AND 3600;
 INSERT OR REPLACE INTO release_data SELECT s.worker,s.pos,a->>'data' FROM local JOIN release_stream s ON s.worker=a->>'worker_id'
 WHERE route=39 AND s.archive=a->>'archive' AND s.boot=a->>'boot' AND s.pos=a->>'seq'
 AND unixepoch()-s.issued BETWEEN 0 AND 3600
 AND step6(16,s.pos,a->>'seq',1,length(debase(a->>'data')),s.total)=1;
 UPDATE release_stream SET pos=pos+1 WHERE worker=(SELECT a->>'worker_id' FROM local WHERE route=39) AND changes()=1;
 INSERT INTO answer SELECT json_object('next_sequence',s.pos),NULL FROM local JOIN release_stream s ON s.worker=a->>'worker_id'
 WHERE route=39 AND changes()=1;
 INSERT INTO generation_offers
 SELECT r.id,r.member,r.boot,r.target,a->>'signature',unixepoch()
 FROM local JOIN generation_ready r ON r.id=a->>'worker_id'
 WHERE route=36 AND a->>'schema_version'='mncs-fabric.generation.v1'
 AND (SELECT count(*) FROM json_each(a))=6 AND json_type(a,'$.signature')='text'
 AND r.member=a->>'membership_id' AND r.boot=a->>'boot' AND r.target=a->>'target'
 AND length(r.boot)=36 AND length(r.target) BETWEEN 1 AND 64
 AND step6(15,0,1,1,length(CAST(a->>'signature' AS BLOB)),1)=1
 AND NOT EXISTS(SELECT 1 FROM generation_offers WHERE worker=r.id AND boot=r.boot);
 INSERT INTO answer SELECT json_object('worker_id',n.id,'membership_id',n.member,
 'release_claim',(SELECT claim FROM release_claims WHERE worker=n.id AND member=n.member),
 'mode',n.mode,'session_generation',n.generation,'observed_at',n.seen,
 'observation',json(n.description->'os_generation'),'authorized_at',o.issued,
 'authorization_digest',CASE WHEN o.signature IS NOT NULL THEN digest(o.signature) END),NULL
 FROM local JOIN nodes n ON n.id=a->>'worker_id' LEFT JOIN generation_offers o
 ON o.worker=n.id AND o.boot=n.description->>'$.os_generation.boot' AND o.member=n.member
 WHERE ((route=36 AND changes()=1) OR (route=37 AND (SELECT count(*) FROM json_each(a))=1))
 AND n.enabled AND NOT n.revoked;
 -- Admin may queue only a public certificate for an active online
 -- enrollment. No key, CSR, callback, host path or command is accepted.
 INSERT INTO leaf_offers
 SELECT n.id,n.member,a->>'certificate',digest(a->>'certificate'),unixepoch()
 FROM local JOIN nodes n ON n.id=a->>'worker_id'
 JOIN joins j ON j.worker=n.id AND j.decision->>'decision'='APPROVED'
 WHERE route=34 AND n.enabled AND NOT n.revoked AND n.mode='ACTIVE'
 AND a->>'schema_version'='mncs-fabric.leaf.v1' AND a->>'membership_id'=n.member
 AND (SELECT count(*) FROM json_each(a))=4 AND json_type(a,'$.certificate')='text'
 AND length(CAST(a->>'certificate' AS BLOB)) BETWEEN 64 AND 8192
 AND substr(a->>'certificate',1,28)='-----BEGIN CERTIFICATE-----'||char(10)
 AND substr(a->>'certificate',-26)='-----END CERTIFICATE-----'||char(10)
 AND substr(a->>'certificate',29,length(a->>'certificate')-54) NOT GLOB '*[^a-zA-Z0-9+/='||char(10)||']*'
 ON CONFLICT(worker) DO UPDATE SET member=excluded.member,leaf=excluded.leaf,
 fingerprint=excluded.fingerprint,issued=excluded.issued;
 INSERT INTO answer SELECT json_object('worker_id',n.id,'membership_id',n.member,
 'session_generation',n.generation,'session_id',n.sid,'observed_at',n.seen,
 'credential',json(n.description->'leaf'),'queued',o.fingerprint,'published_at',o.issued,
 'job_phase',(SELECT phase FROM jobs WHERE worker=n.id AND phase<=5)),NULL
 FROM local JOIN nodes n ON n.id=a->>'worker_id' LEFT JOIN leaf_offers o ON o.worker=n.id AND o.member=n.member
 WHERE ((route=34 AND changes()=1) OR (route=35 AND (SELECT count(*) FROM json_each(a))=1))
 AND n.enabled AND NOT n.revoked;
 INSERT INTO issue(secret) SELECT random_token() FROM local WHERE route=25 AND (a->>'expected_worker_identity' IS NULL OR (length(a->>'expected_worker_identity') BETWEEN 1 AND 128 AND a->>'expected_worker_identity' NOT GLOB '*[^A-Za-z0-9._:-]*')) AND coalesce(a->>'ttl_seconds',600) BETWEEN 1 AND 604800
 AND coalesce(json_type(a,'$.metadata'),'object') IN ('null','object')
 AND NOT EXISTS(SELECT 1 FROM json_each(a,'$.metadata') WHERE type<>'text' OR lower(key) GLOB '*secret*' OR lower(key) GLOB '*token*' OR lower(key) GLOB '*password*' OR lower(key) GLOB '*private*' OR lower(key) GLOB '*credential*');
 UPDATE issue SET doc=(SELECT json_object('schema_version','mncs-fabric.enrollment-authorization.v0.1','issued_at',stamp,
 'expires_at',strftime('%Y-%m-%dT%H:%M:%fZ','now','+'||coalesce(a->>'ttl_seconds',600)||' seconds'),
 'event','created','expected_worker_identity',a->>'expected_worker_identity','metadata',json(coalesce(a->>'metadata','{}')),
 'token_digest',digest(secret)) FROM local,clock);
 INSERT INTO grants SELECT digest(canon(doc)),doc,unixepoch(doc->>'expires_at','subsec') FROM issue;
 INSERT INTO answer SELECT json_set(item,'$.token',secret),NULL FROM permits JOIN issue ON id=digest(canon(doc));
 DELETE FROM issue;
 INSERT INTO answer SELECT json_object('authorizations',json_group_array(json(item))),NULL FROM permits HAVING (SELECT route FROM local)=26;
 INSERT INTO joins SELECT i.doc->>'request_id',g.id,worker,pem,i.doc,NULL FROM incoming i JOIN grants g ON g.id=i.doc->>'authorization_id'
 WHERE i.doc->>'schema_version'='mncs-fabric.enrollment-request.v0.1' AND i.doc->>'request_id'=digest(canon(json_remove(i.doc,'$.request_id')))
 AND i.doc->>'public_key_identity'=digest(pem) AND public_key(pem)=1 AND unixepoch(i.doc->>'requested_at')<=unixepoch()+30
 AND (SELECT count(*) FROM json_each(i.doc))=11 AND json_type(i.doc,'$.metadata')='object'
 AND length(i.doc->>'hostname_hint') BETWEEN 1 AND 255 AND length(i.doc->>'architecture') BETWEEN 1 AND 64
 AND length(i.doc->>'operating_system') BETWEEN 1 AND 64
 AND NOT EXISTS(SELECT 1 FROM json_each(i.doc,'$.metadata') WHERE type<>'text' OR lower(key) GLOB '*secret*' OR lower(key) GLOB '*token*' OR lower(key) GLOB '*password*' OR lower(key) GLOB '*private*' OR lower(key) GLOB '*credential*')
 AND length(worker) BETWEEN 1 AND 128 AND worker NOT GLOB '*[^A-Za-z0-9._:-]*' AND worker GLOB '[A-Za-z0-9]*'
 AND coalesce(g.doc->>'expected_worker_identity',worker)=worker AND NOT EXISTS(SELECT 1 FROM nodes WHERE id=worker) AND instr(worker,char(0))=0
 AND NOT EXISTS(SELECT 1 FROM joins WHERE joins.pem=i.pem AND decision->>'decision'='APPROVED')
 AND NOT EXISTS(SELECT 1 FROM requests r WHERE r.item->>'status'='PENDING' AND (r.worker=i.worker OR r.pem=i.pem))
 AND step6(10,EXISTS(SELECT 1 FROM joins WHERE grant_id=g.id),digest(secret)=g.doc->>'token_digest',1,CAST(unixepoch('subsec')*1000 AS INTEGER),CAST(g.expires*1000 AS INTEGER))=1;
 INSERT INTO answer SELECT item,NULL FROM requests,local WHERE route=27 AND id=a->>'$.request.request_id' AND changes()=1;
 INSERT INTO answer SELECT json_object('requests',json_group_array(json(item))),NULL FROM requests WHERE item->>'status'='PENDING' HAVING (SELECT route FROM local)=28;
 INSERT INTO answer SELECT item,NULL FROM requests,local WHERE route=29 AND id=a->>'request_id';
 UPDATE joins SET decision=json_set(c.doc,'$.decision_id',digest(canon(c.doc))) FROM choices c WHERE joins.id=c.id;
 INSERT INTO answer SELECT decision,NULL FROM joins,local WHERE changes()=1 AND route BETWEEN 30 AND 32 AND id=a->>'request_id';
 INSERT INTO nodes(id,member,enabled,direct) SELECT payload->>'worker_id',payload->>'decision_id',1,0 FROM answer WHERE payload->>'decision'='APPROVED';
 INSERT OR IGNORE INTO queue(id,doc)
 SELECT digest(canon(json_object('client_identity',client,'idempotency_key',k))),
 json_object('schema_version','mncs-fabric.scheduled-work.v0.1','state','QUEUED','client_identity',client,'idempotency_key',k,
 'recurrence_identity',a->>'recurrence_identity','workload_class',coalesce(a->>'workload_class','python'),
 'required_capabilities',json(coalesce(a->>'required_capabilities','[]')),'required_worker_id',a->>'required_worker_id',
 'priority',coalesce(nullif(a->>'priority',0),100),'project',a->>'project','observed_at',stamp,'attempt',1,
 'authority','persistent-fabric','commons_authority','none') FROM
 (SELECT *,coalesce(a->>'idempotency_key',a->>'recurrence_identity') k FROM local WHERE route=19),clock
 WHERE typeof(k)='text' AND length(k) BETWEEN 1 AND 256 AND coalesce(json_type(a,'$.required_capabilities'),'array')='array'
 AND NOT EXISTS(SELECT 1 FROM json_each(a,'$.required_capabilities') WHERE type<>'text' OR length(value)=0);
 INSERT INTO answer SELECT json_set(doc,'$.work_id',id),NULL FROM queue,local WHERE route=19 AND id=digest(canon(json_object('client_identity',client,'idempotency_key',coalesce(a->>'idempotency_key',a->>'recurrence_identity'))));
 UPDATE scheduler SET paused=(SELECT route=22 FROM local) WHERE (SELECT route FROM local) IN (22,23);
 INSERT INTO answer SELECT json_object('paused',json(CASE paused WHEN 1 THEN 'true' ELSE 'false' END)),NULL FROM scheduler,local WHERE route IN (22,23);
 INSERT INTO answer SELECT policy,NULL FROM scheduler,local WHERE route=24;
 INSERT INTO answer SELECT json_object('paused',json(CASE paused WHEN 1 THEN 'true' ELSE 'false' END),'queued',
 json((SELECT json_group_array(json_set(doc,'$.work_id',id) ORDER BY doc->>'priority',id) FROM queue WHERE assigned IS NULL)),
 'authority','persistent-fabric','commons_authority','none'),NULL FROM scheduler,local WHERE route=20;
 DELETE FROM picks;
 INSERT INTO picks SELECT id,min(worker) FROM candidates GROUP BY id;
 INSERT INTO answer SELECT json_object('paused',json(CASE paused WHEN 1 THEN 'true' ELSE 'false' END),
 'dispatched',json((SELECT json_group_array(json_object('work_id',q.id,'worker_id',p.worker) ORDER BY q.doc->>'priority',q.id) FROM picks p JOIN queue q ON q.id=p.id)),
 'held',json((SELECT json_group_array(CASE WHEN paused THEN id ELSE json_object('work_id',id,'reason','NO_ELIGIBLE_WORKER') END) FROM queue WHERE assigned IS NULL AND id NOT IN (SELECT id FROM picks)))),NULL FROM local,scheduler WHERE route=21;
 UPDATE queue SET assigned=p.worker,at=unixepoch(),doc=json_set(doc,'$.state','DISPATCHED','$.worker_id',p.worker) FROM picks p WHERE queue.id=p.id;
 DELETE FROM targets; DELETE FROM current_run;
 UPDATE stages SET phase='FAIL',command=NULL WHERE (run,pos) IN
 (SELECT run,pos FROM head WHERE deadline<unixepoch() OR worker IN (SELECT id FROM nodes WHERE revoked OR NOT enabled));
 INSERT INTO targets SELECT row_number() OVER (ORDER BY n.id),n.id,coalesce(d.config,'{}')
 FROM nodes n LEFT JOIN desired d ON d.worker=n.id,local WHERE route=33 AND n.enabled AND NOT n.revoked
 AND n.id=coalesce(a->>'worker_id',n.id) AND coalesce(a->>'canary_count',1) BETWEEN 1 AND 16
 AND coalesce(a->>'update_class','A') IN ('A','B','C','D','E');
 INSERT INTO current_run SELECT id FROM deployments,local WHERE route=33 AND
 (a->>'resume'=1 OR (a->>'apply'=1 AND active)) ORDER BY id DESC LIMIT 1;
 INSERT INTO deployments(plan,active) SELECT json_object('schema_version','mncs-fabric.fleet-rollout.v0.1',
 'state',CASE WHEN apply THEN 'IN_PROGRESS' ELSE 'PLANNED' END,'canary_count',nc,
 'stop_on_failure',json(CASE WHEN coalesce(a->>'stop_on_failure',1) THEN 'true' ELSE 'false' END),
 'update_class',coalesce(a->>'update_class','A'),'canaries',json((SELECT json_group_array(worker ORDER BY pos) FROM targets WHERE pos<=nc)),
 'remainder',json((SELECT json_group_array(worker ORDER BY pos) FROM targets WHERE pos>nc)),
 'results',json_array(),'canary_status','CANARY_PENDING','reason','operator fleet rollout','created_at',stamp,
 'claim_boundary','sequential operator-authorized rollout plan; canary success requires post-restart READY'),apply FROM
 (SELECT a,min(coalesce(a->>'canary_count',1),(SELECT count(*) FROM targets)) nc,coalesce(a->>'apply',0) apply FROM local WHERE route=33),clock
 WHERE (SELECT count(*) FROM targets) BETWEEN 1 AND 64 AND NOT EXISTS(SELECT 1 FROM current_run) AND a->>'resume' IS NOT 1
 AND NOT EXISTS(SELECT 1 FROM targets,json_each(config,'$.actions') ac
 WHERE ac.value->>'update_class' IS NOT coalesce(a->>'update_class','A'))
 AND apply IN (0,1) AND (NOT apply OR NOT EXISTS(SELECT 1 FROM targets WHERE config->>'update_class' IS NOT NULL AND config->>'update_class'<>coalesce(a->>'update_class','A')));
 INSERT INTO current_run SELECT last_insert_rowid() WHERE changes()=1;
 INSERT INTO stages(run,pos,worker,config,phase,deadline) SELECT id,pos,worker,config,
 CASE WHEN json_array_length(config,'$.actions')>0 THEN 'APPLY' ELSE 'CERTIFY' END,unixepoch()+600*pos
 FROM targets,current_run WHERE changes()=1 AND (SELECT active FROM deployments WHERE deployments.id=current_run.id);
 INSERT INTO answer SELECT body,NULL FROM report JOIN current_run USING(id);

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
 -- A conditional drain is atomic with the idle check. Ordinary operator
 -- actions supersede ownership, even if they leave the node drained.
 DELETE FROM release_claims WHERE worker=(SELECT a->>'worker_id' FROM local
   WHERE route BETWEEN 15 AND 18 AND (route=15 OR length(trim(a->>'reason')) BETWEEN 1 AND 1024));
 INSERT INTO release_claims
 SELECT n.id,n.member,a->>'claim',a->>'release_id',a->>'archive'
 FROM local JOIN nodes n ON n.id=a->>'worker_id'
 WHERE route=41 AND n.enabled AND NOT n.revoked AND n.mode='ACTIVE'
 AND n.member=a->>'membership_id' AND n.link>0 AND n.probing IS NULL
 AND unixepoch()-n.seen BETWEEN 0 AND 15
 AND n.description->>'$.os_generation.boot'=a->>'boot'
 AND n.description->>'$.os_generation.release_id'=a->>'source_id'
 AND n.description->>'$.os_generation.target'=a->>'target'
 AND n.description->>'$.os_generation.online'=1 AND n.description->>'$.os_generation.stage'=40
 AND n.description->>'$.os_generation.trial'=0 AND n.description->>'$.os_generation.handoff'=''
 AND n.description->>'$.os_generation.hdmi'='enabled'
 AND length(a->>'claim')=71 AND length(a->>'release_id')=71 AND length(a->>'archive')=71
 AND json_type(a,'$.opens')='integer' AND json_type(a,'$.closes')='integer'
 AND unixepoch()>=a->>'opens' AND unixepoch()<a->>'closes'
 AND NOT EXISTS(SELECT 1 FROM jobs WHERE worker=n.id AND phase<=5)
 ON CONFLICT(worker) DO NOTHING;
 UPDATE nodes SET mode='DRAINED' WHERE changes()=1 AND id=(SELECT a->>'worker_id' FROM local WHERE route=41);
 INSERT INTO answer SELECT json_object('claimed',changes()),NULL FROM local WHERE route=41;
 UPDATE nodes SET mode='ACTIVE' WHERE mode='DRAINED' AND enabled AND NOT revoked AND link>0
 AND unixepoch()-seen BETWEEN 0 AND 15 AND description->>'$.os_generation.online'=1
 AND description->>'$.os_generation.trial'=0 AND description->>'$.os_generation.stage'=40
 AND description->>'$.os_generation.hdmi'='enabled'
 AND EXISTS(SELECT 1 FROM local JOIN release_claims c ON c.worker=a->>'worker_id'
 WHERE route=42 AND c.worker=nodes.id AND c.member=nodes.member AND c.member=a->>'membership_id'
 AND c.claim=a->>'claim' AND c.release_id=nodes.description->>'$.os_generation.release_id'
 AND c.archive=nodes.description->>'$.os_generation.archive' AND nodes.description->>'$.os_generation.boot'=a->>'boot');
 DELETE FROM release_claims WHERE changes()=1 AND worker=(SELECT a->>'worker_id' FROM local WHERE route=42);
 INSERT INTO answer SELECT json_object('released',changes()),NULL FROM local WHERE route=42;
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
 DELETE FROM chosen;
 INSERT INTO chosen SELECT id,row_number() OVER (ORDER BY id) FROM eligible
 WHERE (SELECT route FROM local) IN (8,9) ORDER BY id LIMIT (SELECT min(64,max(0,CAST(copies AS INTEGER))) FROM submission);
 INSERT INTO jobs(id,origin,dedup,binding,worker,args,upload,phase,created,expires)
 SELECT CASE ordinal WHEN 1 THEN digest(canon(json_array(client,token))) ELSE digest(canon(json_array(client,token,ordinal))) END,
 client,CASE ordinal WHEN 1 THEN token ELSE char(0)||digest(canon(json_array(client,token,ordinal))) END,binding,chosen.worker,a,u.id,CASE WHEN u.id IS NULL THEN 4 ELSE 1 END,
 unixepoch(),unixepoch()+120+(plan->>'timeout_seconds') FROM submission s CROSS JOIN chosen LEFT JOIN uploads u ON
 u.id=(SELECT id FROM uploads WHERE done AND bundle=s.ref->>'bundle_identity' AND archive=s.ref->>'archive_identity' ORDER BY created DESC LIMIT 1)
 WHERE route IN (8,9) AND typeof(copies)='integer'
 AND (a->>'execution_bundle_reference' IS NULL OR u.id IS NOT NULL)
 AND NOT EXISTS(SELECT 1 FROM archive h WHERE h.origin=s.client AND h.token=s.token)
 AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.origin=client AND j.dedup=token)
 AND step6(9,copies,(SELECT count(*) FROM chosen),1,0,0)=1 AND typeof(token)='text' AND length(token) BETWEEN 1 AND 256 AND instr(token,char(0))=0
 AND plan->>'job_identity'=digest(canon(json_remove(plan,'$.job_identity')))
 AND manifest->>'manifest_identity'=digest(canon(json_remove(manifest,'$.manifest_identity')))
 AND plan->>'artifact_manifest_identity'=manifest->>'manifest_identity'
 AND plan->>'timeout_seconds' BETWEEN 1 AND 86400 AND json_type(plan,'$.required_capabilities')='array'
;
 INSERT INTO replicas SELECT j.id,digest(canon(json_array(client,token))),ordinal
 FROM submission s CROSS JOIN chosen JOIN jobs j ON j.id=CASE ordinal WHEN 1 THEN digest(canon(json_array(client,token))) ELSE digest(canon(json_array(client,token,ordinal))) END
 WHERE changes()>0 AND s.copies>1;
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
 DELETE FROM local; DELETE FROM answer;
END;
CREATE TEMP TRIGGER synchronous AFTER INSERT ON input WHEN NEW.kind=9 BEGIN
 DELETE FROM answer; DELETE FROM local;
 INSERT INTO local(rid) VALUES(NEW.b->>'rid');
 INSERT INTO answer SELECT result,reason FROM grouped WHERE id=NEW.b->>'job' AND phase>=6;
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
CREATE TEMP VIEW dispatch_fields AS SELECT j.id,
 json_object('job_plan',json(j.args->'plan'),'artifact_manifest',json(j.args->'manifest'),
 'execution_bundle',json(j.args->'execution_bundle_reference'),'placement_request',json(j.args->'placement'),
 'runtime_observation',json(j.args->'runtime_observation'),'runtime_capability_observation',json(j.args->'runtime_capability_observation'),
 'execution_challenge',json(j.args->'challenge'),'consumer_context',json(j.args->'consumer_context')) fields
 FROM jobs j WHERE j.phase<=5;
CREATE TEMP VIEW transfer AS SELECT j.*,u.bundle,u.archive,coalesce(u.n,0) n,u.total,u.block,
 'transfer-'||substr(j.id,8,32) tid,
 json_object('transfer_schema','mncs-fabric.bundle-transfer.v0.1','transfer_id','transfer-'||substr(j.id,8,32),
 'bundle_identity',u.bundle,'archive_identity',u.archive,'total_bytes',u.total,
 'chunk_bytes',u.block,'chunk_count',u.n) base,
 (SELECT json_group_object(key,json(fields -> key)) FROM dispatch_fields df,json_each(df.fields)
 WHERE df.id=j.id AND type<>'null') scope
 FROM jobs j LEFT JOIN uploads u ON u.id=j.upload JOIN input i ON j.worker=i.peer
 WHERE j.phase BETWEEN 1 AND 5;
CREATE TEMP VIEW returned AS SELECT t.id,t.phase,t.seq,t.n,r.payload p,r.rid,
 CASE WHEN r.type='bundle.response' AND r.payload->>'transfer_id'=t.tid THEN
 CASE r.payload->>'status' WHEN 'TRANSFER_REQUIRED' THEN 1 WHEN 'ALREADY_PRESENT' THEN 2
 WHEN 'ACCEPTED' THEN 3 WHEN 'COMMITTED' THEN 4 ELSE 0 END
 WHEN r.type='execution.result' AND t.phase=5
 AND r.b->>'job_id'=t.args->>'$.plan.job_id' AND r.payload->>'$.record.job_identity'=t.args->>'$.plan.job_identity'
 AND r.payload->>'$.record.artifact_manifest_identity'=t.args->>'$.manifest.manifest_identity'
 AND (t.args->>'placement' IS NULL OR (
 r.payload->>'$.placement_admission.worker_identity'=r.peer AND r.payload->>'$.placement_admission.disposition'='PASS'
 AND r.payload->>'$.placement_admission.placement_request_identity'=t.args->>'$.placement.placement_request_identity'
 AND r.payload->>'$.placement_admission.decision_identity'=digest(canon(json_remove(r.payload->'placement_admission','$.decision_identity')))))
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
 AND probing IS NULL AND NOT EXISTS(SELECT 1 FROM head WHERE worker=NEW.peer AND command IS NOT NULL) AND NOT EXISTS(SELECT 1 FROM transfer WHERE command IS NOT NULL)))
 THEN RAISE(ABORT,'duplicate or unauthorized session') END;
 SELECT CASE WHEN NEW.kind IN (3,4,7) AND NEW.b->>'message_type' IN
 ('worker.session.open','worker.heartbeat','worker.describe.result') AND NOT EXISTS(SELECT 1 FROM observation)
 THEN RAISE(ABORT,'invalid description binding') END;
 UPDATE nodes SET generation=generation+1,sid='session-'||lower(hex(randomblob(18))),link=NEW.link
 WHERE NEW.kind=3 AND id=NEW.peer;
 SELECT CASE WHEN NEW.kind IN (4,7) AND NEW.b->>'message_type'='worker.describe.result'
 AND NOT EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND probing=NEW.b->>'request_id')
 THEN RAISE(ABORT,'unsolicited description') END;
 UPDATE nodes SET seen=unixepoch(),description=CASE WHEN NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat'
 AND unixepoch(description->>'$.resource_snapshot.captured_at')>unixepoch(NEW.b->>'$.payload.description.resource_snapshot.captured_at')
 THEN description ELSE (SELECT doc FROM observation) END,probing=NULL
 WHERE id=NEW.peer AND ((NEW.kind=3) OR (NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat')
 OR (NEW.kind IN (4,7) AND NEW.b->>'message_type'='worker.describe.result' AND probing=NEW.b->>'request_id'));
 INSERT INTO send SELECT 'worker.session.accept',NEW.b->>'request_id','worker-session',
 json_object('session_id',sid,'generation',generation,'heartbeat_seconds',2,
 'controller_contract_identity',digest('mncs.fabric.service.v1')) FROM nodes WHERE id=NEW.peer AND NEW.kind=3;
 INSERT INTO output SELECT body,0 FROM signed WHERE NEW.kind=3;
 DELETE FROM send;

 -- Replies are consumed once and only for the reserved request.
 SELECT CASE WHEN NEW.kind=7 AND NEW.b->>'message_type'='worker.heartbeat' THEN RAISE(ABORT,'unexpected direct heartbeat') END;
 SELECT CASE WHEN NEW.kind IN (4,7) AND NEW.b->>'message_type'='worker.describe.result'
 AND NOT EXISTS(SELECT 1 FROM observation) THEN RAISE(ABORT,'invalid direct description') END;
 DELETE FROM ack;
 INSERT INTO ack SELECT run,pos,phase,config,command FROM head WHERE worker=NEW.peer AND command=NEW.b->>'request_id' AND NEW.kind IN (4,7);
 INSERT INTO stage_log SELECT run,pos,phase,unixepoch(),NEW.b->>'message_type',
 CASE WHEN phase='CERTIFY' AND EXISTS(SELECT 1 FROM optional_ollama) THEN 'OPTIONAL_OLLAMA_OFFLINE'
 WHEN phase='CERTIFY' THEN coalesce(NEW.b->>'$.payload.certification.failing_layer',
 CASE WHEN NEW.b->>'$.payload.certification.disposition' IS NOT 'CERTIFIED' THEN 'NOT_CERTIFIED'
 WHEN NEW.b->>'$.payload.inventory.inventory_identity' IS NOT digest(canon(json_remove(NEW.b->'$.payload.inventory','$.inventory_identity'))) THEN 'INVENTORY_IDENTITY'
 WHEN NEW.b->>'$.payload.certification.certification_identity' IS NOT digest(canon(json_remove(NEW.b->'$.payload.certification','$.certification_identity'))) THEN 'CERTIFICATE_IDENTITY'
 WHEN config->>'version' IS NOT NULL AND config->>'version' IS NOT NEW.b->>'$.payload.inventory.fabric.worker_version' THEN 'VERSION_MISMATCH'
 ELSE 'CERTIFIED' END)
 WHEN phase='STATUS' THEN NEW.b->>'$.payload.state.state'
 WHEN phase='APPLY' THEN coalesce((SELECT value->>'failure_class' FROM json_each(NEW.b,'$.payload.results') WHERE value->>'disposition'<>'PASS' LIMIT 1),'MAINTENANCE_REPLY') END
 FROM ack;
 UPDATE stages SET phase=CASE
 WHEN phase='APPLY' AND NEW.b->>'message_type'='worker.maintenance.result'
 AND json_array_length(NEW.b,'$.payload.results')=json_array_length(config,'$.actions')
 AND NOT EXISTS(SELECT 1 FROM json_each(NEW.b,'$.payload.results') r WHERE r.value->>'disposition' IS NOT 'PASS'
 OR r.value->>'action' IS NOT json_extract(stages.config,'$.actions['||r.key||'].action')
 OR r.value->>'target' IS NOT json_extract(stages.config,'$.actions['||r.key||'].target'))
 THEN CASE WHEN EXISTS(SELECT 1 FROM json_each(NEW.b,'$.payload.results') WHERE value->>'restart_required'=1) THEN 'RESTART' ELSE 'CERTIFY' END
 WHEN phase='CERTIFY' AND NEW.b->>'message_type'='worker.certify.result'
 AND (NEW.b->>'$.payload.certification.disposition'='CERTIFIED' OR EXISTS(SELECT 1 FROM optional_ollama))
 AND NEW.b->>'$.payload.certification.worker_identity'=worker AND NEW.b->>'$.payload.inventory.worker_identity'=worker
 AND NEW.b->'$.payload.certification.profiles'=coalesce(config->'profiles','[]')
 AND NEW.b->>'$.payload.certification.inventory_identity'=NEW.b->>'$.payload.inventory.inventory_identity'
 AND NEW.b->>'$.payload.inventory.inventory_identity'=digest(canon(json_remove(NEW.b->'$.payload.inventory','$.inventory_identity')))
 AND NEW.b->>'$.payload.certification.certification_identity'=digest(canon(json_remove(NEW.b->'$.payload.certification','$.certification_identity')))
 AND (config->>'version' IS NULL OR config->>'version'=NEW.b->>'$.payload.inventory.fabric.worker_version')
 THEN 'STATUS'
 WHEN phase='STATUS' AND NEW.b->>'message_type'='worker.management.result' AND NEW.b->>'$.payload.state.state'='READY'
 AND NEW.b->>'$.payload.state.worker_identity'=worker
 AND NEW.b->>'$.payload.state.management_state_identity'=digest(canon(json_remove(NEW.b->'$.payload.state','$.management_state_identity'))) THEN 'PASS'
 ELSE 'FAIL' END,command=NULL,
 restart=CASE WHEN phase='APPLY' AND EXISTS(SELECT 1 FROM json_each(NEW.b,'$.payload.results') WHERE value->>'restart_required'=1) THEN 1 ELSE restart END,
 cert=coalesce(NEW.b->>'$.payload.certification.certification_identity',cert)
 WHERE (run,pos) IN (SELECT run,pos FROM ack);
 UPDATE stages SET phase='FAIL',command=NULL WHERE (run,pos) IN (SELECT run,pos FROM head WHERE deadline<unixepoch()
 OR (worker=NEW.peer AND command IS NOT NULL AND (NEW.kind=8 OR (NEW.kind=5 AND EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND link=NEW.link)))));
 -- Direct workers have no persistent session generation. Require a fresh
 -- description with the configured target version before certification.
 UPDATE nodes SET probe_at=unixepoch()-110 WHERE NEW.kind=7 AND id=NEW.peer AND EXISTS
 (SELECT 1 FROM head WHERE worker=NEW.peer AND phase='RESTART' AND config->>'version' IS NOT NULL);
 UPDATE stages SET phase='CERTIFY' WHERE phase='RESTART' AND worker=NEW.peer AND NEW.kind=7
 AND NEW.b->>'message_type'='worker.describe.result' AND config->>'version'=NEW.b->>'$.payload.description.worker_service_version';
 UPDATE stages SET phase='CERTIFY' WHERE phase='RESTART' AND worker=NEW.peer AND NEW.kind=3
 AND generation<(SELECT generation FROM nodes WHERE id=NEW.peer);
 INSERT INTO progress SELECT *,step6(4,phase,code,1,seq+1,n) FROM returned WHERE NEW.kind IN (4,7);
 SELECT CASE WHEN NEW.kind IN (4,7) AND NEW.b->>'message_type' NOT IN ('worker.heartbeat','worker.describe.result')
 AND NOT EXISTS(SELECT 1 FROM progress) AND NOT EXISTS(SELECT 1 FROM ack) THEN RAISE(ABORT,'unsolicited response') END;
 UPDATE jobs SET phase=p.next_phase,seq=jobs.seq+(p.code=3),command=NULL,
 reason=CASE WHEN p.next_phase=8 THEN coalesce(p.p->>'diagnostic','invalid result or rejected command') END,
 result=CASE WHEN p.next_phase=6 THEN json_object('results',json_array(json_object(
 'schema_version','mncs-fabric.consumer-result.v0.1','disposition','EXECUTED',
 'worker_identity',NEW.peer,'request_identity',p.rid,'record',json(p.p->'record'),
 'receipt',json(p.p->'receipt'),'placement_admission',json(p.p->'placement_admission'),'job_identity',p.p->>'$.record.job_identity',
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
 WHERE id=NEW.peer AND enabled AND NOT revoked AND ((NEW.kind=6 AND direct AND link=0) OR
 (NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat' AND unixepoch()-unixepoch(description->>'$.resource_snapshot.captured_at')>=120))
 AND NOT EXISTS(SELECT 1 FROM head WHERE worker=NEW.peer AND command IS NOT NULL) AND unixepoch()-probe_at>120 AND NOT EXISTS(SELECT 1 FROM transfer);
 INSERT INTO send SELECT 'worker.describe.request',probing,'worker-description',
 json_object('description_request_identity',digest(probing)) FROM nodes
 WHERE ((NEW.kind=6 AND link=0) OR (NEW.kind=4 AND link=NEW.link)) AND id=NEW.peer AND probing IS NOT NULL AND NOT revoked;
 UPDATE stages SET command='roll-'||random_token(),generation=(SELECT generation FROM nodes WHERE id=NEW.peer)
 WHERE (run,pos) IN (SELECT run,pos FROM head WHERE worker=NEW.peer AND command IS NULL AND phase IN ('APPLY','CERTIFY','STATUS'))
 AND ((NEW.kind=4 AND NEW.b->>'message_type'='worker.heartbeat') OR (NEW.kind=6 AND EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND link=0 AND direct)))
 AND EXISTS(SELECT 1 FROM nodes WHERE id=NEW.peer AND enabled AND NOT revoked AND mode='ACTIVE')
 AND NOT EXISTS(SELECT 1 FROM transfer) AND NOT EXISTS(SELECT 1 FROM send);
 INSERT INTO send SELECT 'worker.'||verb||'.request',command,'worker-'||verb,
 json_set(CASE phase WHEN 'APPLY' THEN json_object('actions',json(config->'actions'),'mode','apply','force',json('false'))
 WHEN 'CERTIFY' THEN json_object('profiles',json(coalesce(config->>'profiles','[]')))
 ELSE json_object('command','status','reason','post-rollout readiness') END,
 '$.'||verb||'_request_identity',digest(canon(json_object('protocol_version','mncs-fabric.protocol.v0.1','message_type','worker.'||verb||'.request',
 'controller_id',controller,'worker_id',worker,'request_id',command))))
 FROM (SELECT *,CASE phase WHEN 'APPLY' THEN 'maintenance' WHEN 'CERTIFY' THEN 'certify' ELSE 'management' END verb FROM head),clock WHERE changes()=1;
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
 CASE WHEN NEW.b->>'message_type'='worker.heartbeat' AND NOT EXISTS(SELECT 1 FROM msg)
 AND EXISTS(SELECT 1 FROM promotion_delivery WHERE id=NEW.peer)
 THEN json_object('session_id',sid,'generation',generation,'command',NULL,
 'promotion',json((SELECT offer FROM promotion_delivery WHERE id=NEW.peer)))
 WHEN NEW.b->>'message_type'='worker.heartbeat' AND NOT EXISTS(SELECT 1 FROM msg)
 AND EXISTS(SELECT 1 FROM release_delivery WHERE worker=NEW.peer)
 THEN json_object('session_id',sid,'generation',generation,'command',NULL,
 'release',json((SELECT offer FROM release_delivery WHERE worker=NEW.peer)))
 WHEN NEW.b->>'message_type'='worker.heartbeat' AND NOT EXISTS(SELECT 1 FROM msg)
 AND EXISTS(SELECT 1 FROM idle_generation WHERE id=NEW.peer)
 THEN json_object('session_id',sid,'generation',generation,'command',NULL,
 'installation',json((SELECT offer FROM idle_generation WHERE id=NEW.peer)))
 WHEN NEW.b->>'message_type'='worker.heartbeat' AND NOT EXISTS(SELECT 1 FROM msg)
 AND EXISTS(SELECT 1 FROM idle_leaf WHERE id=NEW.peer)
 THEN json_object('session_id',sid,'generation',generation,'command',NULL,
 'leaf',json((SELECT offer FROM idle_leaf WHERE id=NEW.peer)))
 ELSE json_object('session_id',sid,'generation',generation,'command',json((SELECT body FROM msg))) END
 FROM nodes WHERE NEW.kind=4 AND id=NEW.peer AND link=NEW.link;
 INSERT INTO output SELECT body,0 FROM signed WHERE NEW.kind=4;
END;
