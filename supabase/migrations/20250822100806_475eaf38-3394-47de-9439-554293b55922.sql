-- Fix search path for the function
CREATE OR REPLACE FUNCTION public.create_file_share_and_notify(
  p_file_id UUID,
  p_shared_with_email TEXT DEFAULT NULL,
  p_share_type TEXT DEFAULT 'public',
  p_permission_level TEXT DEFAULT 'viewer',
  p_expires_at TIMESTAMP WITH TIME ZONE DEFAULT NULL
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_share_token TEXT;
BEGIN
  -- Create the share record
  INSERT INTO file_shares (
    file_id, 
    shared_by_user_id, 
    shared_with_email, 
    share_type, 
    permission_level, 
    expires_at
  ) VALUES (
    p_file_id,
    auth.uid()::text,
    p_shared_with_email,
    p_share_type,
    p_permission_level,
    p_expires_at
  ) RETURNING share_token INTO v_share_token;
  
  RETURN v_share_token;
END;
$$;