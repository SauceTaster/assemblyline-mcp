# Using assemblyline-mcp with Claude Code

## Add the server

```bash
claude mcp add assemblyline \
  --env AL_URL=https://al.example.org \
  --env AL_APIKEY_USER=analyst \
  --env AL_APIKEY=your-keyname:secret \
  -- uvx assemblyline-mcp
```

To enable the destructive/admin tools (deletes, workflow runs, user/service/system
management), add `--env AL_ALLOW_ADMIN=true`. Leave it off unless you need them.

## Verify it works

```bash
# Validate connectivity to your AssemblyLine instance (no mutations):
AL_URL=https://al.example.org AL_APIKEY_USER=analyst AL_APIKEY=your-keyname:secret \
  uvx assemblyline-mcp doctor

# Or run the fully offline end-to-end self-test against a built-in mock:
uvx assemblyline-mcp selftest
```

## Example prompts

- "Submit SHA256 `<hash>` to AssemblyLine and tell me the verdict once it completes."
- "Search the `alert` index for `priority:CRITICAL` in the last 24h and group by status."
- "Get the AI summary and extracted children for file `<hash>`."

## Remove the server

```bash
claude mcp remove assemblyline
```
