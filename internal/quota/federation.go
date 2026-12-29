package quota

import (
 "context"
 "database/sql"
 "errors"
)

// NewFederatedPeriod creates an exact finite lease with a durable expiry.
// A replay is accepted only for the identical, still-open DB period.
func (s *Store) NewFederatedPeriod(ctx context.Context,k Key,limit,expires int64)error{
 if !valid(k.Account)||!valid(k.Period)||limit<=0||expires<=0{return ErrConflict}
 return s.write(ctx,func(ctx context.Context,c *sql.Conn)error{
  var old,until int64;var state,kind,expiry string
  e:=c.QueryRowContext(ctx,"SELECT limit_bytes,status,limit_kind,expires_kind,COALESCE(expires_utc,0) FROM periods WHERE account=? AND period=?",k.Account,k.Period).Scan(&old,&state,&kind,&expiry,&until)
  if e==nil{if old==limit&&state=="active"&&kind=="finite"&&expiry=="at"&&until==expires{return nil};return ErrConflict}
  if !errors.Is(e,sql.ErrNoRows){return e}
  if e=rejectLegacyPartition(ctx,c,k);e!=nil{return e}
  _,e=c.ExecContext(ctx,"INSERT INTO periods VALUES(?,?,'active','finite',?,'at',?,0)",k.Account,k.Period,limit,expires);return e
 })
}

// Closing the DB period is authoritative even when a config removal or
// network acknowledgement is lost. No further reservation can be granted.
func (s *Store) CloseFederatedPeriod(ctx context.Context,k Key,op string,limit,expires int64)error{
 return s.change(ctx,k,"federation-close",op,[]int64{limit,expires},func(ctx context.Context,c *sql.Conn)error{
  if e:=rejectLegacyPartition(ctx,c,k);e!=nil{return e}
  result,e:=c.ExecContext(ctx,"UPDATE periods SET status='closed' WHERE account=? AND period=? AND status='active' AND limit_kind='finite' AND limit_bytes=? AND expires_kind='at' AND expires_utc=?",k.Account,k.Period,limit,expires)
  if e!=nil{return e};n,e:=result.RowsAffected();if e!=nil{return e};if n!=1{return ErrConflict};return nil
 })
}
