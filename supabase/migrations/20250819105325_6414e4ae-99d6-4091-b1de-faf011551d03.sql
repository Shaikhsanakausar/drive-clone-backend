-- Fix security warnings and enable pgcrypto extension

-- Enable pgcrypto extension for gen_random_bytes
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Fix get_user_storage_usage function
CREATE OR REPLACE FUNCTION public.get_user_storage_usage(user_uuid UUID)
RETURNS BIGINT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT COALESCE(SUM(size), 0)
  FROM public.files
  WHERE user_id = user_uuid::text 
    AND is_trashed = FALSE 
    AND is_folder = FALSE;
$$;

-- Fix generate_share_token function  
CREATE OR REPLACE FUNCTION public.generate_share_token()
RETURNS TEXT
LANGUAGE sql
SET search_path = public
AS $$
  SELECT encode(gen_random_bytes(32), 'base64url');
$$;

-- Fix move_to_trash function
CREATE OR REPLACE FUNCTION public.move_to_trash(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  UPDATE public.files 
  SET is_trashed = TRUE, updated_at = now()
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text;
END;
$$;

-- Fix restore_from_trash function
CREATE OR REPLACE FUNCTION public.restore_from_trash(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  UPDATE public.files 
  SET is_trashed = FALSE, updated_at = now()
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text;
END;
$$;

-- Fix permanently_delete_files function
CREATE OR REPLACE FUNCTION public.permanently_delete_files(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  -- Delete from storage first, then database
  DELETE FROM public.files 
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text 
    AND is_trashed = TRUE;
END;
$$;

-- Fix update_updated_at_column function (make sure it has proper search_path)
CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;