-- Create avatars bucket for profile pictures
INSERT INTO storage.buckets (id, name, public) 
VALUES ('avatars', 'avatars', true)
ON CONFLICT (id) DO NOTHING;

-- Create storage policies for avatars bucket
CREATE POLICY "Avatar images are publicly accessible" 
ON storage.objects 
FOR SELECT 
USING (bucket_id = 'avatars');

CREATE POLICY "Users can upload their own avatar" 
ON storage.objects 
FOR INSERT 
WITH CHECK (
  bucket_id = 'avatars' 
  AND auth.uid()::text = (storage.foldername(name))[1]
);

CREATE POLICY "Users can update their own avatar" 
ON storage.objects 
FOR UPDATE 
USING (
  bucket_id = 'avatars' 
  AND auth.uid()::text = (storage.foldername(name))[1]
);

CREATE POLICY "Users can delete their own avatar" 
ON storage.objects 
FOR DELETE 
USING (
  bucket_id = 'avatars' 
  AND auth.uid()::text = (storage.foldername(name))[1]
);

-- Create enhanced sharing table for more granular sharing options
CREATE TABLE public.file_shares (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  file_id UUID NOT NULL,
  shared_by_user_id TEXT NOT NULL,
  shared_with_email TEXT,
  share_token TEXT UNIQUE NOT NULL DEFAULT ('share_' || replace(gen_random_uuid()::text, '-', '')),
  share_type TEXT NOT NULL DEFAULT 'public', -- 'public', 'private'
  permission_level TEXT NOT NULL DEFAULT 'viewer', -- 'viewer', 'editor'
  expires_at TIMESTAMP WITH TIME ZONE,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Enable RLS on file_shares
ALTER TABLE public.file_shares ENABLE ROW LEVEL SECURITY;

-- Create policies for file_shares
CREATE POLICY "Users can create file shares" 
ON public.file_shares 
FOR INSERT 
WITH CHECK (auth.uid()::text = shared_by_user_id);

CREATE POLICY "Users can view their own shares" 
ON public.file_shares 
FOR SELECT 
USING (
  auth.uid()::text = shared_by_user_id 
  OR auth.uid()::text IN (
    SELECT user_id::text FROM profiles WHERE profiles.id::text = auth.uid()::text
  )
);

CREATE POLICY "Users can update their own shares" 
ON public.file_shares 
FOR UPDATE 
USING (auth.uid()::text = shared_by_user_id);

CREATE POLICY "Users can delete their own shares" 
ON public.file_shares 
FOR DELETE 
USING (auth.uid()::text = shared_by_user_id);

-- Add trigger for updated_at
CREATE TRIGGER update_file_shares_updated_at
  BEFORE UPDATE ON public.file_shares
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

-- Create function to send share notification email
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
  v_file_name TEXT;
  v_user_email TEXT;
BEGIN
  -- Get file name and user email
  SELECT files.name INTO v_file_name FROM files WHERE id = p_file_id;
  SELECT email INTO v_user_email FROM auth.users WHERE id = auth.uid();
  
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