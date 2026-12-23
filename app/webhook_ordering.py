"""Monotonic webhook sequence guard. Call only after provider signature verification."""
from fastapi import HTTPException
def validate_event_sequence(db,transaction_id:int,sequence:int)->None:
    if sequence<1: raise HTTPException(status_code=422,detail="Positive provider sequence required.")
    row=db.execute("SELECT provider_sequence FROM transaction_status WHERE transaction_id=?",(transaction_id,)).fetchone()
    if row is not None and sequence<=int(row["provider_sequence"]):
        raise HTTPException(status_code=409,detail="Stale or out-of-order provider event rejected.")
def apply_status_transition(db,transaction_id:int,status:str,sequence:int,updated_at:str)->None:
    validate_event_sequence(db,transaction_id,sequence)
    db.execute("""INSERT INTO transaction_status(transaction_id,status,updated_at,provider_sequence)
    VALUES(?,?,?,?) ON CONFLICT(transaction_id) DO UPDATE SET status=excluded.status,
    updated_at=excluded.updated_at,provider_sequence=excluded.provider_sequence""",
    (transaction_id,status,updated_at,sequence))
