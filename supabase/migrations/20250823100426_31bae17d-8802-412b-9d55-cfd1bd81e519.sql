-- Enable RLS on files table if not already enabled
ALTER TABLE public.files ENABLE ROW LEVEL SECURITY;

-- Create policies for files table
CREATE POLICY "Users can view their own files" 
ON public.files 
FOR SELECT 
USING (user_id = auth.uid()::text);

CREATE POLICY "Users can create their own files" 
ON public.files 
FOR INSERT 
WITH CHECK (user_id = auth.uid()::text);

CREATE POLICY "Users can update their own files" 
ON public.files 
FOR UPDATE 
USING (user_id = auth.uid()::text);

CREATE POLICY "Users can delete their own files" 
ON public.files 
FOR DELETE 
USING (user_id = auth.uid()::text);