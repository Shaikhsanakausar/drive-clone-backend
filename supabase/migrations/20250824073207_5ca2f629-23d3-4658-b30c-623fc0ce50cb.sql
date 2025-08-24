-- Fix infinite recursion in RLS policies by creating security definer functions

-- Create security definer function to check if user is member of workspace
CREATE OR REPLACE FUNCTION public.is_workspace_member(workspace_uuid uuid, user_uuid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'public'
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.workspace_memberships 
    WHERE workspace_id = workspace_uuid AND user_id = user_uuid
  );
$$;

-- Create security definer function to check if user can manage workspace
CREATE OR REPLACE FUNCTION public.can_manage_workspace(workspace_uuid uuid, user_uuid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'public'
AS $$
  SELECT EXISTS (
    SELECT 1 FROM public.workspace_memberships 
    WHERE workspace_id = workspace_uuid 
    AND user_id = user_uuid 
    AND role IN ('owner', 'admin')
  );
$$;

-- Create security definer function to get user workspaces
CREATE OR REPLACE FUNCTION public.get_user_workspaces(user_uuid uuid)
RETURNS SETOF uuid
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'public'
AS $$
  SELECT workspace_id FROM public.workspace_memberships 
  WHERE user_id = user_uuid;
$$;

-- Drop existing problematic policies
DROP POLICY IF EXISTS "Users can view memberships of their workspaces" ON public.workspace_memberships;
DROP POLICY IF EXISTS "Users can view own memberships" ON public.workspace_memberships;
DROP POLICY IF EXISTS "System can create memberships" ON public.workspace_memberships;
DROP POLICY IF EXISTS "Workspace owners and admins can update memberships" ON public.workspace_memberships;
DROP POLICY IF EXISTS "Workspace owners and admins can remove memberships" ON public.workspace_memberships;

-- Create new non-recursive policies for workspace_memberships
CREATE POLICY "Members can view workspace memberships"
ON public.workspace_memberships
FOR SELECT
USING (public.is_workspace_member(workspace_id, auth.uid()));

CREATE POLICY "Allow membership creation during workspace setup"
ON public.workspace_memberships
FOR INSERT
WITH CHECK (true);

CREATE POLICY "Workspace admins can update memberships"
ON public.workspace_memberships
FOR UPDATE
USING (public.can_manage_workspace(workspace_id, auth.uid()));

CREATE POLICY "Workspace admins can remove memberships"
ON public.workspace_memberships
FOR DELETE
USING (public.can_manage_workspace(workspace_id, auth.uid()));

-- Fix workspace policies
DROP POLICY IF EXISTS "Users can view workspaces they belong to" ON public.workspaces;
DROP POLICY IF EXISTS "Users can view workspaces they are members of" ON public.workspaces;

CREATE POLICY "Users can view their workspaces"
ON public.workspaces
FOR SELECT
USING (id = ANY(SELECT public.get_user_workspaces(auth.uid())));

-- Fix files policies to remove recursion
DROP POLICY IF EXISTS "Users can view files in their workspaces or their own files" ON public.files;
DROP POLICY IF EXISTS "Users can create files in their workspaces or personal files" ON public.files;
DROP POLICY IF EXISTS "Users can update files in their workspaces or their own files" ON public.files;
DROP POLICY IF EXISTS "Users can delete files in their workspaces or their own files" ON public.files;

-- Recreate files policies without recursion
CREATE POLICY "Users can view accessible files"
ON public.files
FOR SELECT
USING (
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid())) OR
  (shared_publicly = true AND public_share_token IS NOT NULL)
);

CREATE POLICY "Users can create files"
ON public.files
FOR INSERT
WITH CHECK (
  auth.uid()::text = user_id AND (
    workspace_id IS NULL OR 
    public.is_workspace_member(workspace_id, auth.uid())
  )
);

CREATE POLICY "Users can update accessible files"
ON public.files
FOR UPDATE
USING (
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid()))
);

CREATE POLICY "Users can delete accessible files"
ON public.files
FOR DELETE
USING (
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid()))
);

-- Fix workspace invitation policies
DROP POLICY IF EXISTS "Users can view invitations for their workspaces" ON public.workspace_invitations;
DROP POLICY IF EXISTS "Users can view invitations for manageable workspaces" ON public.workspace_invitations;
DROP POLICY IF EXISTS "Owners/admins can create invitations" ON public.workspace_invitations;
DROP POLICY IF EXISTS "Owners/admins can delete invitations" ON public.workspace_invitations;

CREATE POLICY "Admins can view workspace invitations"
ON public.workspace_invitations
FOR SELECT
USING (public.can_manage_workspace(workspace_id, auth.uid()));

CREATE POLICY "Admins can create workspace invitations"
ON public.workspace_invitations
FOR INSERT
WITH CHECK (public.can_manage_workspace(workspace_id, auth.uid()));

CREATE POLICY "Admins can delete workspace invitations"
ON public.workspace_invitations
FOR DELETE
USING (public.can_manage_workspace(workspace_id, auth.uid()));