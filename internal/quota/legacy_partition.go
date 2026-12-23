package quota

import (
 "context"
 "database/sql"
 "errors"
 "net/url"
 "os"
 "path/filepath"
 "time"
)

// LegacyNativeBalance is a single committed SQLite snapshot. It proves the
// existing account/period and exclusive native ticket meter, not a live service
// or a completed migration. Zero Expires means the legacy DB has no deadline.
type LegacyNativeBalance struct {
 Server, Store string
 Key Key
 Limit, Confirmed, Pending, Sequence, Expires int64
 Partitioned bool
 PartitionOperation string `json:",omitempty"`
}

const legacyPartitionKind = "legacy-native-partition"

// One SQL read gives a consistent snapshot even while native tickets settle.
func (s *Store) legacyNativeBalance(ctx context.Context,q queryer,k Key,allowExpired bool)(LegacyNativeBalance,error){
 var b LegacyNativeBalance
 if !valid(k.Account)||!valid(k.Period){return b,ErrConflict}
 b.Server,b.Store,b.Key=s.server,s.id,k
 var state,kind,expiry string
 var opening,settled,sampled,nativeBindings,allBindings,sourceCount,otherTickets,partitions int64
 e:=q.QueryRowContext(ctx,`
 SELECT p.status,p.limit_kind,COALESCE(p.limit_bytes,0),p.expires_kind,COALESCE(p.expires_utc,0),p.sequence,
 q.opening_bytes,q.settled_bytes,q.sampled_bytes,q.pending_bytes,
 (SELECT COUNT(*) FROM meter_bindings m WHERE (m.account,m.period)=(p.account,p.period) AND m.traffic_domain='account-total' AND m.authority='ticket' AND m.source='native'),
 (SELECT COUNT(*) FROM meter_bindings m WHERE (m.account,m.period)=(p.account,p.period)),
 (SELECT COUNT(*) FROM source_epochs x WHERE (x.account,x.period)=(p.account,p.period)),
 (SELECT COUNT(*) FROM tickets t WHERE (t.account,t.period)=(p.account,p.period) AND t.meter<>'native'),
 (SELECT COUNT(*) FROM receipts r WHERE (r.account,r.period)=(p.account,p.period) AND r.kind=?),
 COALESCE((SELECT r.id FROM receipts r WHERE (r.account,r.period)=(p.account,p.period) AND r.kind=? LIMIT 1),'')
 FROM periods p JOIN quantities q ON (p.account,p.period)=(q.account,q.period)
 WHERE p.account=? AND p.period=?`,legacyPartitionKind,legacyPartitionKind,k.Account,k.Period).Scan(&state,&kind,&b.Limit,&expiry,&b.Expires,&b.Sequence,&opening,&settled,&sampled,&b.Pending,&nativeBindings,&allBindings,&sourceCount,&otherTickets,&partitions,&b.PartitionOperation)
 if e!=nil{return LegacyNativeBalance{},e}
 if state!="active"||kind!="finite"||b.Limit<=0||b.Sequence<0||nativeBindings!=1||allBindings!=1||sourceCount!=0||sampled!=0||otherTickets!=0||partitions>1{return LegacyNativeBalance{},ErrConflict}
 if (expiry=="none"&&b.Expires!=0)||(expiry=="at"&&(b.Expires<=0||(!allowExpired&&b.Expires<=time.Now().Unix())))||(expiry!="none"&&expiry!="at"){return LegacyNativeBalance{},ErrConflict}
 b.Confirmed,e=add(opening,settled);if e!=nil{return LegacyNativeBalance{},e}
 used,e:=add(b.Confirmed,b.Pending);if e!=nil||used>b.Limit{return LegacyNativeBalance{},ErrConflict}
 b.Partitioned=partitions==1
 if b.Partitioned!=valid(b.PartitionOperation){return LegacyNativeBalance{},ErrConflict}
 return b,nil
}
func (s *Store) InspectLegacyNative(ctx context.Context,k Key)(LegacyNativeBalance,error){
 ctx,cancel:=context.WithTimeout(ctx,time.Second);defer cancel()
 return s.legacyNativeBalance(ctx,s.policyDB,k,false)
}

// InspectPartitionedLegacy reads the actual receipt operation and balance in
// one snapshot. Expired periods remain readable for status only, not admission.
func (s *Store) InspectPartitionedLegacy(ctx context.Context,k Key,operation string)(LegacyNativeBalance,error){
 if !valid(operation){return LegacyNativeBalance{},ErrConflict}
 ctx,cancel:=context.WithTimeout(ctx,time.Second);defer cancel()
 b,e:=s.legacyNativeBalance(ctx,s.policyDB,k,true)
 if e!=nil{return LegacyNativeBalance{},e}
 if !b.Partitioned||b.PartitionOperation!=operation||b.Expires<=0{return LegacyNativeBalance{},ErrConflict}
 return b,nil
}

// PartitionLegacyNative is a DB-only cutover primitive. No CLI may invoke it
// without the future durable cross-store journal, admission fence and exact
// config publication. It never creates a new account/period, resets usage or
// opens the remote escrow. A committed reduction can only be replayed exactly.
func (s *Store) PartitionLegacyNative(ctx context.Context,k Key,op string,expected LegacyNativeBalance,localLimit,expires int64)(LegacyNativeBalance,error){
 if expected.Server!=s.server||expected.Store!=s.id||expected.Key!=k||expected.Partitioned||expected.PartitionOperation!=""||expected.Pending!=0||expected.Confirmed<0||localLimit<=0||localLimit>=expected.Limit||localLimit<expected.Confirmed||expires<=time.Now().Unix()||(expected.Expires!=0&&expected.Expires!=expires){return LegacyNativeBalance{},ErrConflict}
 e:=s.change(ctx,k,legacyPartitionKind,op,[]any{expected,localLimit,expires},func(ctx context.Context,c *sql.Conn)error{
  current,e:=s.legacyNativeBalance(ctx,c,k,false);if e!=nil{return e}
  if current!=expected{return ErrConflict}
  result,e:=c.ExecContext(ctx,"UPDATE periods SET limit_bytes=?,expires_kind='at',expires_utc=? WHERE account=? AND period=? AND status='active' AND limit_kind='finite' AND limit_bytes=? AND sequence=?",localLimit,expires,k.Account,k.Period,expected.Limit,expected.Sequence)
  if e!=nil{return e};n,e:=result.RowsAffected();if e!=nil{return e};if n!=1{return ErrConflict};return nil
 })
 if e!=nil{return LegacyNativeBalance{},e}
 current,e:=s.InspectLegacyNative(ctx,k)
 if e!=nil{return LegacyNativeBalance{},e}
 if !current.Partitioned||current.PartitionOperation!=op||current.Limit!=localLimit||current.Expires!=expires||current.Confirmed<expected.Confirmed||current.Sequence<=expected.Sequence{return LegacyNativeBalance{},ErrConflict}
 return current,nil
}

// Existing lifecycle shortcuts cannot reset a partition's local budget while
// remote escrow might still be outstanding. A coordinated migration lifecycle
// must explicitly settle both authorities before replacing the period.
func rejectLegacyPartition(ctx context.Context,c *sql.Conn,k Key)error{
 var exists int
 if e:=c.QueryRowContext(ctx,"SELECT EXISTS(SELECT 1 FROM receipts WHERE account=? AND kind=?)",k.Account,legacyPartitionKind).Scan(&exists);e!=nil{return e}
 if exists!=0{return ErrConflict}
 return nil
}

// ReadPartitionedLegacy is the coordinator's observation-only entry point.
// Its service has a read-only mount of the native quota directory. Never
// open the writer, acquire its write lock, or change SQLite journal settings.
// SQLite reads committed WAL data, not an immutable/stale copy. A missing
// or inaccessible WAL sidecar fails closed instead of creating authority.
func ReadPartitionedLegacy(ctx context.Context,dir,server,id string,k Key,operation string)(LegacyNativeBalance,error){
 var zero LegacyNativeBalance
 if !valid(server)||!valid(id)||!valid(operation){return zero,ErrConflict}
 ctx,cancel:=context.WithTimeout(ctx,3*time.Second);defer cancel()
 path,e:=filepath.Abs(filepath.Join(dir,"ledger.sqlite"));if e!=nil{return zero,e}
 real,e:=filepath.EvalSymlinks(filepath.Dir(path));if e!=nil||real!=filepath.Dir(path){return zero,ErrConflict}
 if _,e=os.Lstat(filepath.Join(real,"bootstrap.pending"));!os.IsNotExist(e){return zero,ErrConflict}
 if e=secureAncestors(path);e!=nil{return zero,e}
 if e=private(real,true);e!=nil{return zero,e}
 if e=private(path,false);e!=nil{return zero,e}
 for _,suffix:=range []string{"-wal","-shm","-journal"}{
  if e=private(path+suffix,false);e!=nil&&!os.IsNotExist(e){return zero,e}
 }
 addr:=url.URL{Scheme:"file",Path:path}
 addr.RawQuery=url.Values{"mode":{"ro"},"_pragma":{"query_only(ON)","busy_timeout(250)","foreign_keys(ON)","trusted_schema(OFF)"}}.Encode()
 db,e:=sql.Open("sqlite",addr.String());if e!=nil{return zero,e};defer db.Close()
 db.SetMaxOpenConns(1)
 tx,e:=db.BeginTx(ctx,&sql.TxOptions{ReadOnly:true});if e!=nil{return zero,e};defer tx.Rollback()
 var dbID,dbServer,mode string
 var rev,userRev,queryOnly,untrusted int
 if e=tx.QueryRowContext(ctx,"SELECT store_id,server_id,schema_version FROM store_meta WHERE singleton=1").Scan(&dbID,&dbServer,&rev);e!=nil{return zero,e}
 if e=tx.QueryRowContext(ctx,"PRAGMA user_version").Scan(&userRev);e!=nil{return zero,e}
 if e=tx.QueryRowContext(ctx,"PRAGMA journal_mode").Scan(&mode);e!=nil{return zero,e}
 if e=tx.QueryRowContext(ctx,"PRAGMA query_only").Scan(&queryOnly);e!=nil{return zero,e}
 if e=tx.QueryRowContext(ctx,"PRAGMA trusted_schema").Scan(&untrusted);e!=nil{return zero,e}
 if dbID!=id||dbServer!=server||rev!=1||userRev!=1||mode!="wal"||queryOnly!=1||untrusted!=0{return zero,errors.New("read-only quota identity or SQLite policy differs")}
 s:=&Store{server:server,id:id}
 b,e:=s.legacyNativeBalance(ctx,tx,k,true)
 if e!=nil{return zero,e}
 if !b.Partitioned||b.PartitionOperation!=operation||b.Expires<=0{return zero,ErrConflict}
 if e=tx.Commit();e!=nil{return zero,e}
 return b,nil
}
