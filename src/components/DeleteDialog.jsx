import { AlertDialog } from '@base-ui/react/alert-dialog';
import { Loader2, Trash2 } from 'lucide-react';
import { useAppStore } from '../store/useAppStore';
import { Button } from './ui/Button';

export function DeleteDialog() {
  const open = useAppStore((s) => s.deleteModalOpen);
  const setOpen = useAppStore((s) => s.setDeleteModalOpen);
  const name = useAppStore((s) => s.name);
  const busyAction = useAppStore((s) => s.busyAction);
  const deleteCurrentScript = useAppStore((s) => s.deleteCurrentScript);

  const isDeleting = busyAction === 'deleting';

  return (
    <AlertDialog.Root open={open} onOpenChange={setOpen}>
      <AlertDialog.Portal>
        <AlertDialog.Backdrop className="ui-backdrop" />
        <AlertDialog.Popup className="ui-dialog ui-dialog-sm">
          <div className="dialog-icon-row">
            <div className="dialog-icon-badge is-danger">
              <Trash2 size={18} strokeWidth={1.5} />
            </div>
          </div>
          <AlertDialog.Title className="dialog-title">
            Delete “{name || 'Untitled script'}”?
          </AlertDialog.Title>
          <AlertDialog.Description className="dialog-desc">
            This removes the script and stops serving its loadstring endpoint right
            away. You cannot undo this action.
          </AlertDialog.Description>
          <div className="dialog-actions">
            <AlertDialog.Close
              render={
                <Button variant="secondary" size="md" disabled={isDeleting}>
                  Cancel
                </Button>
              }
            />
            <Button
              variant="danger-solid"
              size="md"
              onClick={deleteCurrentScript}
              disabled={isDeleting}
            >
              {isDeleting ? (
                <>
                  <Loader2 size={15} strokeWidth={1.5} className="spin" />
                  <span>Deleting…</span>
                </>
              ) : (
                <span>Delete script</span>
              )}
            </Button>
          </div>
        </AlertDialog.Popup>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  );
}
