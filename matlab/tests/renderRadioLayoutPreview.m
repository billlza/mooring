function renderRadioLayoutPreview(output)
% Export the six-panel synthetic history at its initial and enlarged sizes.
% SPDX-License-Identifier: GPL-3.0-or-later
    samples = mooring.readRadioSamples(fixtureFile("radio-samples.csv"));
    events = mooring.readRadioEvents(fixtureFile("radio-events.csv"));
    bands = ["B1"; "B3"; "B7"; "B20"; "n28"; "n78"];
    attached = find(samples.service == "attached");
    assert(numel(attached) >= numel(bands));
    labels = string(samples.band);
    labels(attached) = bands(1 + mod((0:numel(attached)-1)', numel(bands)));
    samples.band = categorical(labels);
    if ~isfolder(output)
        mkdir(output);
    end
    fig = mooring.plotRadio(samples, Events=events, Visible="off");
    cleanup = onCleanup(@() close(fig));
    fig.Units = "pixels";
    drawnow;
    saveFigure(fig, output, "default");
    fig.Position(3:4) = [1100 950];
    drawnow;
    saveFigure(fig, output, "expanded");
end

function saveFigure(fig, output, name)
    exportgraphics(fig, fullfile(output, name + ".png"), "Resolution", 120);
    exportgraphics(fig, fullfile(output, name + ".pdf"), "ContentType", "vector");
end
