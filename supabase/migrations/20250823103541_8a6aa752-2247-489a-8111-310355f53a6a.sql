-- Create workspace tables
CREATE TABLE public.workspaces (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT,
  owner_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Create workspace memberships table
CREATE TABLE public.workspace_memberships (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('owner', 'admin', 'member')),
  joined_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now(),
  UNIQUE(workspace_id, user_id)
);

-- Create workspace invitations table
CREATE TABLE public.workspace_invitations (
  id UUID NOT NULL DEFAULT gen_random_uuid() PRIMARY KEY,
  workspace_id UUID NOT NULL REFERENCES public.workspaces(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  invited_by UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('admin', 'member')),
  expires_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT (now() + INTERVAL '7 days'),
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT now()
);

-- Add workspace_id to files table if it doesn't exist
DO $$ 
BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'files' AND column_name = 'workspace_id') THEN
        ALTER TABLE public.files ADD COLUMN workspace_id UUID REFERENCES public.workspaces(id) ON DELETE SET NULL;
    END IF;
END $$;

-- Enable RLS on all workspace tables
ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspace_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.workspace_invitations ENABLE ROW LEVEL SECURITY;

-- Workspace policies
CREATE POLICY "Users can view workspaces they belong to"
ON public.workspaces FOR SELECT
USING (
  id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid()
  )
);

CREATE POLICY "Users can create workspaces"
ON public.workspaces FOR INSERT
WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "Workspace owners and admins can update"
ON public.workspaces FOR UPDATE
USING (
  id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

CREATE POLICY "Workspace owners can delete"
ON public.workspaces FOR DELETE
USING (auth.uid() = owner_id);

-- Workspace membership policies
CREATE POLICY "Users can view memberships of their workspaces"
ON public.workspace_memberships FOR SELECT
USING (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid()
  )
);

CREATE POLICY "System can create memberships"
ON public.workspace_memberships FOR INSERT
WITH CHECK (true);

CREATE POLICY "Workspace owners and admins can update memberships"
ON public.workspace_memberships FOR UPDATE
USING (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

CREATE POLICY "Workspace owners and admins can remove memberships"
ON public.workspace_memberships FOR DELETE
USING (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

-- Workspace invitation policies
CREATE POLICY "Users can view invitations for their workspaces"
ON public.workspace_invitations FOR SELECT
USING (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

CREATE POLICY "Workspace owners and admins can create invitations"
ON public.workspace_invitations FOR INSERT
WITH CHECK (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

CREATE POLICY "Workspace owners and admins can delete invitations"
ON public.workspace_invitations FOR DELETE
USING (
  workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid() AND role IN ('owner', 'admin')
  )
);

-- Update files RLS policies to include workspace access
DROP POLICY IF EXISTS "Users can view their own files" ON public.files;
DROP POLICY IF EXISTS "Users can create their own files" ON public.files;
DROP POLICY IF EXISTS "Users can update their own files" ON public.files;
DROP POLICY IF EXISTS "Users can delete their own files" ON public.files;

-- New files policies that consider workspace access
CREATE POLICY "Users can view files in their workspaces or their own files"
ON public.files FOR SELECT
USING (
  user_id = auth.uid()::text OR
  (workspace_id IS NOT NULL AND workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid()
  ))
);

CREATE POLICY "Users can create files in their workspaces or personal files"
ON public.files FOR INSERT
WITH CHECK (
  user_id = auth.uid()::text AND (
    workspace_id IS NULL OR
    workspace_id IN (
      SELECT workspace_id FROM public.workspace_memberships 
      WHERE user_id = auth.uid()
    )
  )
);

CREATE POLICY "Users can update files in their workspaces or their own files"
ON public.files FOR UPDATE
USING (
  user_id = auth.uid()::text OR
  (workspace_id IS NOT NULL AND workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid()
  ))
);

CREATE POLICY "Users can delete files in their workspaces or their own files"
ON public.files FOR DELETE
USING (
  user_id = auth.uid()::text OR
  (workspace_id IS NOT NULL AND workspace_id IN (
    SELECT workspace_id FROM public.workspace_memberships 
    WHERE user_id = auth.uid()
  ))
);

-- Create helper functions
CREATE OR REPLACE FUNCTION public.user_in_workspace(_workspace_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.workspace_memberships
    WHERE workspace_id = _workspace_id AND user_id = auth.uid()
  );
$$;

CREATE OR REPLACE FUNCTION public.user_can_manage_workspace(_workspace_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE SECURITY DEFINER
SET search_path = public
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.workspace_memberships
    WHERE workspace_id = _workspace_id 
      AND user_id = auth.uid() 
      AND role IN ('owner','admin')
  );
$$;

-- Function to accept workspace invitations
CREATE OR REPLACE FUNCTION public.accept_workspace_invitation(invitation_email TEXT, workspace_uuid UUID)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  invitation_record public.workspace_invitations;
  user_email TEXT;
BEGIN
  -- Get the current user's email
  SELECT email INTO user_email FROM auth.users WHERE id = auth.uid();
  
  -- Check if invitation exists and is valid
  SELECT * INTO invitation_record 
  FROM public.workspace_invitations 
  WHERE email = invitation_email 
    AND workspace_id = workspace_uuid 
    AND expires_at > now();
  
  -- If invitation doesn't exist or expired
  IF invitation_record IS NULL THEN
    RETURN FALSE;
  END IF;
  
  -- Check if email matches current user
  IF user_email != invitation_email THEN
    RETURN FALSE;
  END IF;
  
  -- Add user to workspace
  INSERT INTO public.workspace_memberships (workspace_id, user_id, role)
  VALUES (workspace_uuid, auth.uid(), invitation_record.role)
  ON CONFLICT (workspace_id, user_id) DO NOTHING;
  
  -- Delete the invitation
  DELETE FROM public.workspace_invitations 
  WHERE id = invitation_record.id;
  
  RETURN TRUE;
END;
$$;

-- Create triggers for updated_at
CREATE TRIGGER update_workspaces_updated_at
  BEFORE UPDATE ON public.workspaces
  FOR EACH ROW
  EXECUTE FUNCTION public.update_updated_at_column();

-- Insert owner as member when workspace is created
CREATE OR REPLACE FUNCTION public.handle_new_workspace()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  INSERT INTO public.workspace_memberships (workspace_id, user_id, role)
  VALUES (NEW.id, NEW.owner_id, 'owner');
  RETURN NEW;
END;
$$;

CREATE TRIGGER on_workspace_created
  AFTER INSERT ON public.workspaces
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_workspace();