import { Tooltip } from '@base-ui/react/tooltip';
import { Keycap } from './Keycap';

export function AppTooltip({ label, shortcut, side = 'bottom', children }) {
  return (
    <Tooltip.Root>
      <Tooltip.Trigger render={children} />
      <Tooltip.Portal>
        <Tooltip.Positioner side={side} sideOffset={8} className="ui-portal-z">
          <Tooltip.Popup className="ui-tooltip">
            <span>{label}</span>
            {shortcut ? <Keycap className="ui-tooltip-kbd">{shortcut}</Keycap> : null}
          </Tooltip.Popup>
        </Tooltip.Positioner>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}
