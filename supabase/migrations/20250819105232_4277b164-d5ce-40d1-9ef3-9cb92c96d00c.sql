-- Add folder support and enhanced file management features

-- Add new columns to files table for enhanced functionality
ALTER TABLE public.files 
ADD COLUMN IF NOT EXISTS is_folder BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS parent_folder_id UUID REFERENCES public.files(id) ON DELETE SET NULL,
ADD COLUMN IF NOT EXISTS is_starred BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS is_trashed BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS last_accessed_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
ADD COLUMN IF NOT EXISTS shared_publicly BOOLEAN DEFAULT FALSE,
ADD COLUMN IF NOT EXISTS public_share_token TEXT UNIQUE;

-- Create index for better performance
CREATE INDEX IF NOT EXISTS idx_files_parent_folder ON public.files(parent_folder_id);
CREATE INDEX IF NOT EXISTS idx_files_user_folder ON public.files(user_id, parent_folder_id);
CREATE INDEX IF NOT EXISTS idx_files_starred ON public.files(user_id, is_starred) WHERE is_starred = TRUE;
CREATE INDEX IF NOT EXISTS idx_files_trashed ON public.files(user_id, is_trashed) WHERE is_trashed = TRUE;
CREATE INDEX IF NOT EXISTS idx_files_recent ON public.files(user_id, last_accessed_at);

-- Create user profiles table for enhanced user management
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  display_name TEXT,
  avatar_url TEXT,
  bio TEXT,
  storage_quota_bytes BIGINT DEFAULT 5368709120, -- 5GB default
  created_at TIMESTAMP WITH TIME ZONE DEFAULT now(),
  updated_at TIMESTAMP WITH TIME ZONE DEFAULT now()
);

-- Enable RLS on profiles
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- Profiles policies
CREATE POLICY "Users can view all profiles" ON public.profiles
  FOR SELECT USING (true);

CREATE POLICY "Users can update own profile" ON public.profiles
  FOR UPDATE USING (auth.uid() = id);

CREATE POLICY "Users can insert own profile" ON public.profiles
  FOR INSERT WITH CHECK (auth.uid() = id);

-- Create function and trigger for profile creation
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  INSERT INTO public.profiles (id, display_name)
  VALUES (NEW.id, COALESCE(NEW.raw_user_meta_data->>'full_name', NEW.email));
  RETURN NEW;
END;
$$;

-- Drop existing trigger if it exists and create new one
DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- Update profiles updated_at trigger
CREATE TRIGGER update_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

-- Update files table policies to work with folders
DROP POLICY IF EXISTS "Users can view their own files" ON public.files;
DROP POLICY IF EXISTS "Users can insert their own files" ON public.files;
DROP POLICY IF EXISTS "Users can update their own files" ON public.files;
DROP POLICY IF EXISTS "Users can delete their own files" ON public.files;

-- New comprehensive policies for files
CREATE POLICY "Users can view their own files and folders" ON public.files
  FOR SELECT USING (
    auth.uid()::text = user_id 
    OR (shared_publicly = TRUE AND public_share_token IS NOT NULL)
  );

CREATE POLICY "Users can insert their own files and folders" ON public.files
  FOR INSERT WITH CHECK (auth.uid()::text = user_id);

CREATE POLICY "Users can update their own files and folders" ON public.files
  FOR UPDATE USING (auth.uid()::text = user_id);

CREATE POLICY "Users can delete their own files and folders" ON public.files
  FOR DELETE USING (auth.uid()::text = user_id);

-- Function to calculate user storage usage
CREATE OR REPLACE FUNCTION public.get_user_storage_usage(user_uuid UUID)
RETURNS BIGINT
LANGUAGE sql
STABLE
SECURITY DEFINER
AS $$
  SELECT COALESCE(SUM(size), 0)
  FROM public.files
  WHERE user_id = user_uuid::text 
    AND is_trashed = FALSE 
    AND is_folder = FALSE;
$$;

-- Function to generate share token
CREATE OR REPLACE FUNCTION public.generate_share_token()
RETURNS TEXT
LANGUAGE sql
AS $$
  SELECT encode(gen_random_bytes(32), 'base64url');
$$;

-- Function to move file to trash (soft delete)
CREATE OR REPLACE FUNCTION public.move_to_trash(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE public.files 
  SET is_trashed = TRUE, updated_at = now()
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text;
END;
$$;

-- Function to restore from trash
CREATE OR REPLACE FUNCTION public.restore_from_trash(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  UPDATE public.files 
  SET is_trashed = FALSE, updated_at = now()
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text;
END;
$$;

-- Function to permanently delete files
CREATE OR REPLACE FUNCTION public.permanently_delete_files(file_ids UUID[])
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
  -- Delete from storage first, then database
  DELETE FROM public.files 
  WHERE id = ANY(file_ids) 
    AND user_id = auth.uid()::text 
    AND is_trashed = TRUE;
END;
$$;