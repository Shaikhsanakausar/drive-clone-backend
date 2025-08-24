-- Fix workspace creation RLS policy issue
DROP POLICY IF EXISTS "Users can create workspaces" ON public.workspaces;
DROP POLICY IF EXISTS "Workspace owners can delete" ON public.workspaces;
DROP POLICY IF EXISTS "Workspace owners and admins can update" ON public.workspaces;

-- Create proper workspace policies
CREATE POLICY "Users can create their own workspaces"
ON public.workspaces
FOR INSERT
WITH CHECK (auth.uid() = owner_id);

CREATE POLICY "Workspace owners can update their workspaces"
ON public.workspaces
FOR UPDATE
USING (auth.uid() = owner_id);

CREATE POLICY "Workspace owners can delete their workspaces"
ON public.workspaces
FOR DELETE
USING (auth.uid() = owner_id);

-- Fix files policies to ensure personal files are accessible
DROP POLICY IF EXISTS "Users can view accessible files" ON public.files;
DROP POLICY IF EXISTS "Users can create files" ON public.files;
DROP POLICY IF EXISTS "Users can update accessible files" ON public.files;
DROP POLICY IF EXISTS "Users can delete accessible files" ON public.files;

-- Create improved files policies
CREATE POLICY "Users can view their files and workspace files"
ON public.files
FOR SELECT
USING (
  -- Personal files (no workspace)
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  -- Workspace files (if user is member)
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid())) OR
  -- Publicly shared files
  (shared_publicly = true AND public_share_token IS NOT NULL)
);

CREATE POLICY "Users can create files in personal or workspace storage"
ON public.files
FOR INSERT
WITH CHECK (
  auth.uid()::text = user_id AND (
    -- Allow personal files
    workspace_id IS NULL OR 
    -- Allow workspace files if user is member
    public.is_workspace_member(workspace_id, auth.uid())
  )
);

CREATE POLICY "Users can update their files and workspace files"
ON public.files
FOR UPDATE
USING (
  -- Personal files
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  -- Workspace files if user is member
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid()))
);

CREATE POLICY "Users can delete their files and workspace files"
ON public.files
FOR DELETE
USING (
  -- Personal files
  (auth.uid()::text = user_id AND workspace_id IS NULL) OR
  -- Workspace files if user is member
  (workspace_id IS NOT NULL AND public.is_workspace_member(workspace_id, auth.uid()))
);

-- Ensure the workspace membership creation trigger works
DROP TRIGGER IF EXISTS handle_new_workspace_trigger ON public.workspaces;

CREATE TRIGGER handle_new_workspace_trigger
AFTER INSERT ON public.workspaces
FOR EACH ROW
EXECUTE FUNCTION public.handle_new_workspace();